// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Client public API, key rotation, 1-RTT frame handling, timers, and close.

///|
pub fn Client::next_cid(self : Client) -> Bool {
  guard self.offered_ids.length() > 0 else { return false }
  let (seq, cid, _) = self.offered_ids.remove(0)
  self.sender.queue_control(RetireConnectionId(self.dcid_seq))
  self.dcid_seq = seq
  self.dcid = cid
  true
}

///|
pub fn Client::update_keys(self : Client) -> Bool {
  guard self.confirmed &&
    self.rx_phase == self.key_phase &&
    self.sender.recovery.flight.largest_acked() >= self.phase_start else {
    return false
  }
  self.next_write_phase()
  true
}

///|
pub fn Client::is_connected(self : Client) -> Bool {
  self.tls.is_connected()
}

///|
pub fn Client::phase(self : Client) -> Phase {
  self.phase
}

///|
pub fn Client::alpn(self : Client) -> String? {
  self.tls.alpn()
}

///|
pub fn Client::suite_code(self : Client) -> Int32 {
  match self.tls.suite() {
    Some(suite) => suite.code()
    None => 0
  }
}

///|
pub fn Client::server_cid(self : Client) -> Bytes {
  self.dcid
}

///|
pub fn Client::negotiated_version(self : Client) -> UInt32 {
  self.version
}

///|
pub fn Client::versions(self : Client) -> Array[UInt32] {
  self.versions.copy()
}

///|
pub fn Client::install_zero_rtt(self : Client, keys : @crypto.Keys) -> Unit {
  self.zero_rtt_tx = Some(keys)
}

///|
pub fn Client::early_accepted(self : Client) -> Bool {
  self.tls.early_accepted()
}

///|
fn Client::on_app_frames(
  self : Client,
  frames : Array[@frame.Frame],
  now : Int64,
  path~ : UInt64 = 0UL,
) -> Unit raise {
  for frame in frames {
    match frame {
      Ack(largest~, ..) | AckEcn(largest~, ..) => {
        self.core.on_ack_received(
          Level::Application,
          largest.reinterpret_as_int64(),
        )
        self.sender.on_ack(frame, now)
      }
      PathAck(path_id~, ..) | PathAckEcn(path_id~, ..) =>
        self.on_path_ack(frame, path_id, now)
      Stream(id~, offset~, fin~, data~) => {
        self.streams.accept(id, offset, data, fin~)
        let event = Readable(id)
        if self.streams.streams.contains(id) && !self.events.contains(event) {
          self.events.push(event)
        }
      }
      Crypto(offset~, data~) => {
        let ready = self.core.on_crypto_frame(Level::Application, offset, data) catch {
          _ => return self.close(crypto_buffer_exceeded, b"", now)
        }
        if ready.length() > 0 {
          self.tls.crypto(Application, ready[:]) catch {
            @alert.Alert(kind~, ..) =>
              return self.close(
                crypto_error + kind.code().to_uint64(),
                b"TLS alert",
                now,
              )
          }
          self.absorb()
        }
      }
      HandshakeDone => {
        self.confirmed = true
        self.handshake_gone = true
        self.handshake_out.clear()
      }
      NewConnectionId(seq~, retire_prior_to~, conn_id~, reset_token~) =>
        self.on_new_id(seq, retire_prior_to, conn_id, reset_token)
      MaxData(v) => self.sender.on_max_data(v)
      MaxStreamData(id~, max~) => self.sender.on_max_stream_data(id, max)
      ResetStream(id~, error_code~, ..) =>
        self.events.push(Reset(id, error_code))
      StopSending(id~, error_code~) => self.events.push(Stopped(id, error_code))
      PathNewConnectionId(path_id~, seq~, conn_id~, ..) =>
        if path_id > self.paths.local_max() {
          return self.close(protocol_violation, b"a path never agreed", now)
        } else {
          ignore(self.paths.on_peer_cid(path_id, seq, conn_id))
        }
      PathRetireConnectionId(path_id~, seq~) =>
        ignore(self.paths.retire_peer_cid(path_id, seq))
      PathStatus(path_id~, seq~, available~) =>
        if path_id > self.paths.local_max() {
          return self.close(protocol_violation, b"a path never agreed", now)
        } else {
          ignore(self.paths.on_status(path_id, seq, available))
        }
      PathAbandon(path_id~, ..) => ignore(self.paths.abandon(path_id))
      MaxPathId(max~) => self.paths.on_max_path_id(max)
      PathCidsBlocked(..) => ()
      PathChallenge(data) =>
        if path == 0UL {
          self.sender.queue_control(PathResponse(data))
        } else {
          ignore(self.send_on(path, [PathResponse(data)], now))
        }
      PathResponse(data) =>
        if path != 0UL {
          ignore(self.paths.prove(path, data))
        }
      @frame.Datagram(data~) => {
        self.datagrams.push(data)
        if !self.events.contains(Event::Datagram) {
          self.events.push(Event::Datagram)
        }
      }
      ConnectionClose(error_code~, ..) => {
        self.phase = Draining
        self.close_at = now + self.cfg.close_period
        self.events.push(Closed(error_code))
        return
      }
      _ => ()
    }
  }
  if path != 0UL && self.phase == Active {
    match self.ack_on(path, 0UL) {
      Some(ack) => ignore(self.send_on(path, [ack], now))
      None => ()
    }
  }
}

///|
pub fn Client::open_stream(self : Client, id : UInt64) -> Bool {
  guard self.phase == Active else { return false }
  guard @stream.is_local(id, server=false) && @stream.is_bidi(id) else {
    return false
  }
  self.sender.sched.queue(id, 0UL)
  true
}

///|
pub fn Client::write(
  self : Client,
  id : UInt64,
  data : Bytes,
  fin~ : Bool = false,
) -> Unit {
  self.sender.queue_stream(id, data)
  if fin {
    self.sender.queue_fin(id)
  }
}

///|
pub fn Client::read(self : Client, id : UInt64) -> Bytes {
  let data = self.streams.read(id)
  if data.length() > 0 {
    if self.streams.max_data() is Some(max) {
      self.sender.queue_control(MaxData(max))
    }
    if self.streams.max_stream_data(id) is Some(max) {
      self.sender.queue_control(MaxStreamData(id~, max~))
    }
  }
  data
}

///|
pub fn Client::finished(self : Client, id : UInt64) -> Bool {
  self.streams.finished(id)
}

///|
pub fn Client::open_uni(self : Client) -> UInt64 {
  let id = self.next_uni * 4UL + 2UL
  self.next_uni = self.next_uni + 1UL
  id
}

///|
pub fn Client::buffered(self : Client, id : UInt64) -> UInt64 {
  self.sender.buffered(id)
}

///|
pub fn Client::take_events(self : Client) -> Array[Event] {
  let out = self.events.copy()
  self.events.clear()
  out
}

///|
pub fn Client::send_datagram(self : Client, data : Bytes) -> Bool {
  self.sender.queue_datagram(data)
}

///|
pub fn Client::take_datagrams(self : Client) -> Array[Bytes] {
  let out = self.datagrams.copy()
  self.datagrams.clear()
  out
}

///|
pub fn Client::tick(self : Client, now : Int64) -> Unit {
  self.at = now
  match self.phase {
    Closing => if now >= self.close_at { self.phase = Draining }
    Draining => ()
    Active => {
      if self.idle_timeout > 0L && now - self.last_rx >= self.idle_timeout {
        return self.close(0UL, b"", now)
      }
      let pto = self.sender.recovery.pto()
      self.initial_out.tick(now, pto)
      self.handshake_out.tick(now, pto)
      self.tick_paths(now)
      let _ = self.sender.on_pto_timeout(now)
      if !self.tls.is_connected() &&
        now - self.last_tx >= pto &&
        self.initial_out.flight.length() == 0 &&
        self.handshake_out.flight.length() == 0 {
        self.last_tx = now
        self.probes.push(self.build_probe())
      }
    }
  }
}

///|
pub fn Client::probe(self : Client, now : Int64) -> Array[Bytes] {
  self.at = now
  guard self.phase == Active && !self.tls.is_connected() else { return [] }
  [self.build_probe()]
}

///|
fn Client::build_probe(self : Client) -> Bytes {
  let pn = self.core.next_packet_number(Level::Initial)
  let payload = @packet.payload([@frame.Ping])
  let build = body => {
    seal_long(
      Initial,
      1U,
      self.dcid,
      self.scid,
      pn,
      4,
      body,
      self.initial_tx,
      token=self.token,
    )
  }
  pad(payload, build, min_datagram)
}

///|
pub fn Client::close(
  self : Client,
  error_code : UInt64,
  reason : Bytes,
  now : Int64,
  application~ : Bool = false,
) -> Unit {
  guard self.phase == Active else { return }
  self.at = now
  let level = self.send_level()
  let frame = if application && level == Level::Application {
    @frame.ConnectionClose(error_code~, frame_type=None, reason~)
  } else if application {
    @frame.ConnectionClose(
      error_code=application_error,
      frame_type=Some(0UL),
      reason~,
    )
  } else {
    @frame.ConnectionClose(error_code~, frame_type=Some(0UL), reason~)
  }
  self.phase = Closing
  self.close_frame = Some(frame)
  self.close_level = level
  self.close_at = now + self.cfg.close_period
  self.events.push(Closed(error_code))
}
