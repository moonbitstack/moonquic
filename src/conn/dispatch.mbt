// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Server handshake steps, version negotiation, datagram assembly, and key-phase roll.

///|
fn[A] Session::drain_steps(
  self : Session[A],
  tls : @tls.Conn,
  now : Int64,
) -> Unit {
  for step in tls.steps() {
    match step {
      Send(Initial, data) => self.initial_out.write(data)
      Send(Handshake, data) => self.handshake_out.write(data)
      Send(Application, data) => self.send_app_crypto(data)
      Keys(Handshake, client~, server~) => {
        if tls.suite() is Some(suite) {
          self.suite = suite_of(suite)
        }
        self.adopt_declared(tls, now)
        self.install_handshake_keys(client, server)
      }
      Keys(Application, client~, server~) =>
        self.install_app_keys(client, server)
      Keys(_, ..) => ()
      Early(secret~, suite~) =>
        self.install_zero_rtt(
          @crypto.zero_rtt(secret[:], suite=suite_of(suite)),
        )
    }
  }
  if tls.is_connected() && !self.confirmed {
    self.confirmed = true
    self.handshake_gone = true
    self.handshake_out.clear()
    self.sender.queue_control(HandshakeDone)
    self.events.push(Connected)
  }
}

///|
fn[A] Session::on_first_crypto(
  self : Session[A],
  frames : Array[@frame.Frame],
  pn : Int64,
  now : Int64,
) -> Unit {
  self.core.conn.on_packet_received(
    Level::Initial,
    pn,
    @packet.payload_elicits_ack(frames),
  )
  for frame in frames {
    guard frame is Crypto(offset~, data~) else { continue }
    let ready = self.core.conn.on_crypto_frame(Level::Initial, offset, data) catch {
      _ => return self.close(crypto_buffer_exceeded, b"", now)
    }
    self.first_flight.write_bytesview(ready)
  }
  let buffered = self.first_flight.to_bytes()
  match client_version_information(buffered[:]) {
    Incomplete =>
      if buffered.length() > 65536 {
        return self.close(crypto_buffer_exceeded, b"", now)
      }
    Absent => self.begin_handshake(self.first_version, now)
    Malformed =>
      return self.close(
        if self.first_version == @packet.version1 {
          transport_parameter_error
        } else {
          version_negotiation_error
        },
        b"malformed version_information",
        now,
      )
    Present(chosen, available) => {
      if chosen != self.first_version || !available.contains(chosen) {
        return self.close(version_negotiation_error, b"chosen version", now)
      }
      self.begin_handshake(choose_version(self.cfg, chosen, available), now)
    }
  }
}

///|
fn[A] Session::begin_handshake(
  self : Session[A],
  version : UInt32,
  now : Int64,
) -> Unit {
  guard self.pending is Some(p) else { return }
  if version != self.first_version {
    self.initial_rx_other = Some(self.core.initial_keys)
    self.core.convert_to(version)
    self.version = version
    self.constants = @crypto.Version::of(version).unwrap()
  }
  let tls = @tls.Conn::quic_server(
    p.config,
    params=declared_for(p.base, version, self.cfg.versions[:]),
    rand=p.rand,
    now?=p.wall,
  )
  self.tls = Some(tls)
  self.pending = None
  let buffered = self.first_flight.to_bytes()
  tls.crypto(tls_level(Level::Initial), buffered[:]) catch {
    @alert.Alert(kind~, ..) =>
      return self.close(
        crypto_error + kind.code().to_uint64(),
        b"TLS alert",
        now,
      )
  }
  self.drain_steps(tls, now)
}

///|
fn[A] Session::adopt_declared(
  self : Session[A],
  tls : @tls.Conn,
  now : Int64,
) -> Unit {
  guard tls.peer_params() is Some(raw) else { return }
  guard decode_opt(raw[:]) is Some(params) else {
    return self.close(transport_parameter_error, b"", now)
  }
  match params_fault(params[:], server=true) {
    Some(fault) => return self.close(fault.code, fault.reason, now)
    None => ()
  }
  match find(params[:], VersionInformation) {
    Some(p) =>
      match read_version_information(p.value[:]) {
        Some((chosen, _)) =>
          if chosen != self.first_version {
            return self.close(version_negotiation_error, b"chosen version", now)
          }
        None => return self.close(transport_parameter_error, b"", now)
      }
    None => ()
  }
  match find(params[:], InitialScid) {
    Some(p) if p.value == self.peer_cid => ()
    _ => return self.close(transport_parameter_error, b"", now)
  }
  self.apply_peer_params(params)
  let peer = Limits::read(params[:])
  self.ids.limit = peer.active_connection_ids
  self.sender.sched.on_params(
    data=peer.data,
    bidi=peer.stream_data_bidi_local,
    uni=peer.stream_data_uni,
  )
  self.sender.ack_exponent = peer.ack_delay_exponent.to_int()
}

///|
fn[A] Session::overhead(self : Session[A], level : Level) -> Int32 {
  match level {
    Initial => 31 + self.peer_cid.length() + self.cid.length()
    Handshake => 30 + self.peer_cid.length() + self.cid.length()
    Application => 21 + self.peer_cid.length()
  }
}

///|
fn[A] Session::assemble(self : Session[A], now : Int64) -> Unit raise {
  let limit = self.cfg.max_datagram.to_int()
  let planned : Array[(Level, Bytes, Int64)] = []
  let mut used = 0
  let mut floor = false
  for level in [Level::Initial, Level::Handshake] {
    if (level == Level::Initial && self.initial_gone) ||
      (level == Level::Handshake && (self.handshake_gone || self.hs_tx is None)) {
      continue
    }
    let frames : Array[@frame.Frame] = []
    let cost = self.overhead(level)
    let mut room = limit - used - cost
    let space = self.core.conn.space(level)
    if space.ack_pending() && space.build_ack(0UL) is Some(ack) {
      frames.push(ack)
      room = room - @frame.encode(ack).length()
    }
    let outbox = self.outbox(level)
    let run = outbox.take(room - 7)
    if run is Some((at, size)) {
      let data = outbox.bytes[at:at + size].to_owned()
      frames.push(Crypto(offset=at.to_uint64(), data~))
    }
    guard frames.length() > 0 else { continue }
    let pn = self.core.conn.next_packet_number(level)
    if run is Some(sent) {
      outbox.flight[pn] = sent
      outbox.deadline = now + (self.sender.recovery.pto() << outbox.backoff)
    }
    let payload = @packet.payload(frames)
    floor = floor || level == Level::Initial
    used = used + payload.length() + cost
    planned.push((level, payload, pn))
    break
  }
  guard planned.length() > 0 else { return self.next_app_packet(now) }
  let datagram = Buffer()
  for i, packet in planned {
    let (level, payload, pn) = packet
    let build = (body : Bytes) => self.seal(level, body, pn)
    if i == planned.length() - 1 && floor {
      datagram.write_bytesview(
        pad(payload, build, min_datagram - datagram.length()),
      )
    } else {
      datagram.write_bytesview(build(payload))
    }
  }
  self.out.push(datagram.to_bytes())
}

///|
fn[A] Session::next_app_packet(self : Session[A], now : Int64) -> Unit raise {
  guard self.app_tx is Some(_) else { return }
  let space = self.core.conn.space(Level::Application)
  let ack = if space.ack_pending() { space.build_ack(0UL) } else { None }
  match self.sender.poll_send(now) {
    Some((pn, frames)) => {
      space.advance_past(pn)
      match ack {
        Some(a) if @frame.encode(a).length() <= control_room =>
          self.emit(Level::Application, [a, ..frames], pn)
        Some(a) => {
          self.emit(Level::Application, frames, pn)
          self.send(Level::Application, [a])
        }
        None => self.emit(Level::Application, frames, pn)
      }
    }
    None => if ack is Some(a) { self.send(Level::Application, [a]) }
  }
}

///|
fn roll(
  secret : Bytes,
  keys : @crypto.Keys,
  suite : @crypto.Suite,
  version~ : @crypto.Version = @crypto.version,
) -> (Bytes, @crypto.Keys) {
  let (next, rolled) = @crypto.next(secret[:], suite~, version~)
  (next, { ..rolled, hp: keys.hp, })
}

///|
fn[A] Session::open_app(
  self : Session[A],
  packet : Bytes,
  keys : @crypto.Keys,
  largest : Int64,
  path~ : UInt64 = 0UL,
) -> (Array[@frame.Frame], Int64)? raise @packet.Refused {
  let n = self.cid.length()
  let opened = recv_short(packet, n, keys, largest~, path~)
  guard opened is None && self.app_rx_secret.length() > 0 else { return opened }
  let (rx_secret, next) = roll(
    self.app_rx_secret,
    keys,
    self.suite,
    version=self.constants,
  )
  let moved = recv_short(packet, n, next, largest~, path~)
  guard moved is Some(_) && self.app_tx is Some(tx) else { return None }
  let (tx_secret, written) = roll(
    self.app_tx_secret,
    tx,
    self.suite,
    version=self.constants,
  )
  self.app_rx = Some(next)
  self.app_rx_secret = rx_secret
  self.app_tx = Some(written)
  self.app_tx_secret = tx_secret
  self.key_phase = !self.key_phase
  moved
}
