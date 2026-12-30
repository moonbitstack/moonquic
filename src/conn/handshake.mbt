// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Client transport parameters, version negotiation, Retry, long-header decrypt, and key phase.

///|
fn Client::adopt_peer_params(self : Client) -> Unit {
  guard self.tls.peer_params() is Some(raw) else { return }
  self.peer_params = raw
  self.reset_token = find(decode(raw[:]), StatelessResetToken).map(p => p.value) catch {
    _ => None
  }
  guard decode_opt(raw[:]) is Some(params) else {
    return self.close(transport_parameter_error, b"", self.at)
  }
  match params_fault(params[:], server=false) {
    Some(fault) => return self.close(fault.code, fault.reason, self.at)
    None => ()
  }
  self.check_version_information(params[:])
  if !same_param(params, OriginalDcid, self.original_dcid) {
    return self.close(transport_parameter_error, b"", self.at)
  }
  match self.retry_scid {
    Some(scid) =>
      if !same_param(params, RetryScid, scid) {
        return self.close(transport_parameter_error, b"", self.at)
      }
    None =>
      if find(params[:], RetryScid) is Some(_) {
        return self.close(transport_parameter_error, b"", self.at)
      }
  }
  if !same_param(params, InitialScid, self.server_scid) {
    return self.close(transport_parameter_error, b"", self.at)
  }
  let peer = Limits::read(params[:])
  self.sender.sched.on_params(
    data=peer.data,
    bidi=peer.stream_data_bidi_remote,
    uni=peer.stream_data_uni,
  )
  self.sender.on_max_data(peer.data)
  self.sender.on_peer_datagram(peer.datagram_frame)
  self.peer_grease_bit = peer_greases_bit(params[:])
  if find(params[:], PreferredAddress) is Some(p) {
    self.preferred = Preferred::decode(p.value[:])
  }
  match find(params[:], InitialMaxPathId) {
    Some(p) =>
      match p.as_int() {
        Some(max) => self.paths.on_max_path_id(max)
        None => ()
      }
    None => ()
  }
  self.sender.ack_exponent = peer.ack_delay_exponent.to_int()
  if find(params[:], MaxIdleTimeout) is Some(_) {
    self.idle_timeout = idle_timeout(
      self.cfg.idle_timeout,
      peer.idle_timeout.reinterpret_as_int64() * 1000L,
    )
  }
}

///|
fn Client::check_version_information(
  self : Client,
  params : ArrayView[Param],
) -> Unit {
  let at = self.at
  match find(params, VersionInformation) {
    Some(p) =>
      match read_version_information(p.value[:]) {
        Some((chosen, available)) => {
          if chosen != self.version {
            return self.close(version_negotiation_error, b"chosen version", at)
          }
          guard self.negotiated else { return }
          if available.length() == 0 {
            return self.close(version_negotiation_error, b"no versions", at)
          }
          let offered = available.copy()
          offered.push(self.version)
          match self.would_pick(offered[:]) {
            Some(pick) =>
              if pick != self.version {
                return self.close(
                  version_negotiation_error, b"a version this client would not have chosen",
                  at,
                )
              }
            None => ()
          }
        }
        None => return self.close(version_negotiation_error, b"malformed", at)
      }
    None => ()
  }
}

///|
fn Client::would_pick(self : Client, offered : ArrayView[UInt32]) -> UInt32? {
  for version in self.offered {
    if offered.contains(version) {
      return Some(version)
    }
  }
  None
}

///|
fn same_param(params : Array[Param], kind : Kind, want : Bytes) -> Bool {
  match find(params[:], kind) {
    Some(p) => p.value == want
    None => false
  }
}

///|
fn Client::settle_zero_rtt(self : Client) -> Unit {
  guard self.zero_sent &&
    self.zero_rtt_tx is Some(_) &&
    self.tls.is_connected() &&
    !self.zero_rejected else {
    return
  }
  if self.tls.early_accepted() {
    self.sender.requeue_all()
  } else {
    self.zero_rejected = true
    self.sender.requeue_all()
  }
  self.zero_rtt_tx = None
}

///|
fn Client::accepts(self : Client, version : UInt32) -> Bool {
  version == self.version ||
  (!self.confirmed && version == self.sent_version) ||
  (!self.confirmed && self.offered.contains(version))
}

///|
fn Client::initial_rx_for(self : Client, version : UInt32) -> @crypto.Keys? {
  if version == self.version {
    return Some(self.initial_rx)
  }
  if version == self.sent_version {
    match self.initial_rx_other {
      Some(keys) => return Some(keys)
      None => ()
    }
  }
  match @crypto.Version::of(version) {
    Some(constants) =>
      Some(@crypto.initial(self.salt_dcid[:], version=constants).1)
    None => None
  }
}

///|
fn Client::standing(
  self : Client,
  level : Level,
  path~ : UInt64 = 0UL,
) -> Standing {
  {
    server: false,
    streams: self.streams,
    sched: self.sender.sched,
    sent: self.core.space_on(path, level).issued(),
  }
}

///|
fn Client::on_retry(self : Client, packet : Bytes, h : @packet.Long) -> Unit {
  guard !self.retried && !self.seen_server_cid else { return }
  guard @packet.read_retry(packet[:]) is Some((_, token, _)) else { return }
  guard @crypto.retry_ok(packet[:], self.original_dcid[:]) else { return }
  self.retried = true
  self.token = token
  self.dcid = h.scid
  self.retry_scid = Some(h.scid)
  self.server_scid = h.scid
  self.seen_server_cid = true
  let constants = @crypto.Version::of(self.sent_version).unwrap()
  let (tx, rx) = @crypto.initial(h.scid[:], version=constants)
  self.salt_dcid = h.scid
  self.initial_tx = tx
  self.initial_rx = rx
  self.initial_out.rewind()
}

///|
fn Client::on_versions(
  self : Client,
  packet : BytesView,
  h : @packet.Long,
) -> Unit raise {
  guard !self.seen_server_cid && !self.negotiated else { return }
  guard h.dcid == self.scid else { return }
  match @packet.read_versions(packet[:]) {
    Some((dcid, scid, offered)) => {
      guard dcid == self.scid && scid == self.dcid else { return }
      self.versions = offered
      guard !offered.contains(self.version) else { return }
      match self.pick_version(offered[:]) {
        Some(chosen) => self.restart(chosen)
        None => ()
      }
    }
    None => ()
  }
}

///|
fn Client::pick_version(self : Client, offered : ArrayView[UInt32]) -> UInt32? {
  for version in self.offered {
    if offered.contains(version) && version != self.sent_version {
      return Some(version)
    }
  }
  None
}

///|
fn Client::restart(self : Client, version : UInt32) -> Unit raise {
  let constants = match @crypto.Version::of(version) {
    Some(constants) => constants
    None => return
  }
  self.tls = @tls.Conn::quic_client(
    self.config,
    self.host,
    params=with_version_information(self.declared, version, self.offered[:]),
    rand=self.rand,
    now=self.wall,
  )
  let (tx, rx) = @crypto.initial(self.salt_dcid[:], version=constants)
  self.negotiated = true
  self.version = version
  self.sent_version = version
  self.constants = constants
  self.initial_tx = tx
  self.initial_rx = rx
  self.initial_rx_other = None
  if self.zero_sent || self.zero_rtt_tx is Some(_) {
    self.zero_rtt_tx = None
    self.zero_rejected = true
    self.sender.requeue_all()
  }
  self.initial_out.clear()
  self.handshake_out.clear()
  self.absorb()
}

///|
fn Client::adopt_version(self : Client, version : UInt32) -> Unit {
  guard version != self.version && !self.confirmed else { return }
  let constants = match @crypto.Version::of(version) {
    Some(constants) => constants
    None => return
  }
  self.initial_rx_other = Some(self.initial_rx)
  self.initial_rx = @crypto.initial(self.salt_dcid[:], version=constants).1
  self.initial_tx = @crypto.initial(self.salt_dcid[:], version=constants).0
  self.version = version
  self.constants = constants
  if self.zero_rtt_tx is Some(_) {
    self.zero_rtt_tx = None
    self.zero_rejected = true
    self.sender.requeue_all()
  }
}

///|
fn Client::on_long(
  self : Client,
  level : Level,
  h : @packet.Long,
  packet : Bytes,
  keys : @crypto.Keys,
  now : Int64,
) -> Unit {
  let space = self.core.space(level)
  let opened : (Array[@frame.Frame], Int64)? = recv_long(
    packet,
    keys,
    largest=space.largest_received(),
  ) catch {
    _ => return self.close(frame_encoding_error, b"", now)
  }
  guard opened is Some((frames, pn)) else { return }
  self.adopt_version(h.version)
  if self.seen_server_cid && h.scid != self.server_scid {
    return
  }
  let at = match @packet.read_header(packet[:]) {
    Some((_, tail)) => tail.at
    None => return
  }
  if reserved_set(packet, keys, at, short=false) {
    return self.close(protocol_violation, b"reserved bits set", now)
  }
  guard !space.seen(pn) else { return }
  match frames_fault(level, frames, self.standing(level)) {
    Some(fault) => return self.close(fault.code, fault.reason, now)
    None => ()
  }
  if !self.seen_server_cid {
    self.dcid = h.scid
    self.server_scid = h.scid
    self.seen_server_cid = true
  }
  self.last_rx = now
  self.core.on_packet_received(level, pn, @packet.payload_elicits_ack(frames))
  let mut closing : UInt64? = None
  let ready = Buffer()
  for frame in frames {
    match frame {
      Crypto(offset~, data~) => {
        let contiguous = self.core.on_crypto_frame(level, offset, data) catch {
          _ => return self.close(crypto_buffer_exceeded, b"", now)
        }
        ready.write_bytesview(contiguous)
      }
      ConnectionClose(error_code~, ..) => closing = Some(error_code)
      _ => ()
    }
  }
  if ready.length() > 0 {
    self.tls.crypto(tls_level(level), ready.to_bytes()[:]) catch {
      @alert.Alert(kind~, ..) =>
        return self.close(
          crypto_error + kind.code().to_uint64(),
          b"TLS alert",
          now,
        )
    }
  }
  self.absorb()
  match closing {
    Some(code) => {
      self.phase = Draining
      self.close_at = now + self.cfg.close_period
      self.events.push(Closed(code))
    }
    None => ()
  }
}
