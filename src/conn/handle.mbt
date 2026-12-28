// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Session packet handlers (Initial, Handshake, 0-RTT, 1-RTT) and frame dispatch.

///|
fn[A] Session::standing(
  self : Session[A],
  level : Level,
  path~ : UInt64 = 0UL,
) -> Standing {
  {
    server: true,
    streams: self.streams,
    sched: self.sender.sched,
    sent: self.core.conn.space_on(path, level).issued(),
  }
}

///|
fn[A] Session::admit(
  self : Session[A],
  level : Level,
  frames : Array[@frame.Frame],
  now : Int64,
  path~ : UInt64 = 0UL,
) -> Bool {
  match frames_fault(level, frames, self.standing(level, path~)) {
    Some(fault) => {
      self.close(fault.code, fault.reason, now)
      false
    }
    None =>
      match
        path_ack_fault(frames, p => {
          self.core.conn.space_on(p, Level::Application).issued()
        }) {
        Some(fault) => {
          self.close(fault.code, fault.reason, now)
          false
        }
        None => true
      }
  }
}

///|
fn[A] Session::initial_keys_for(
  self : Session[A],
  datagram : Bytes,
) -> @crypto.Keys {
  if self.initial_rx_other is Some(keys) {
    match @packet.read_header(datagram) {
      Some((h, _)) if h.version == self.first_version && !self.confirmed =>
        return keys
      _ => ()
    }
  }
  self.core.initial_keys
}

///|
fn[A] Session::on_initial(
  self : Session[A],
  datagram : Bytes,
  now : Int64,
) -> Unit raise {
  guard !self.initial_gone else { return }
  let space = self.core.conn.space(Level::Initial)
  let keys = self.initial_keys_for(datagram)
  let opened : (Array[@frame.Frame], Int64)? = recv_long(
    datagram,
    keys,
    largest=space.largest_received(),
  ) catch {
    _ => return self.close(frame_encoding_error, b"", now)
  }
  guard opened is Some((frames, pn)) else { return }
  self.last_rx = now
  guard !space.seen(pn) else { return }
  let at = match @packet.read_header(datagram) {
    Some((_, tail)) => tail.at
    None => return
  }
  if reserved_set(datagram, keys, at, short=false) {
    return self.close(protocol_violation, b"reserved bits set", now)
  }
  guard self.admit(Level::Initial, frames, now) else { return }
  match self.pending {
    Some(_) => self.on_first_crypto(frames, pn, now)
    None =>
      match self.tls {
        Some(tls) => self.on_crypto(tls, Level::Initial, frames, pn, now)
        None => {
          let _ = self.core.on_frames(Level::Initial, frames, pn)
          self.adopt_peer_params()
        }
      }
  }
  self.on_frames(Level::Initial, frames, now)
}

///|
fn[A] Session::on_handshake(
  self : Session[A],
  datagram : Bytes,
  now : Int64,
) -> Unit raise {
  guard self.hs_rx is Some(keys) && !self.handshake_gone else { return }
  let space = self.core.conn.space(Level::Handshake)
  let opened : (Array[@frame.Frame], Int64)? = recv_long(
    datagram,
    keys,
    largest=space.largest_received(),
  ) catch {
    _ => return self.close(frame_encoding_error, b"", now)
  }
  guard opened is Some((frames, pn)) else { return }
  self.last_rx = now
  guard !space.seen(pn) else { return }
  let at = match @packet.read_header(datagram) {
    Some((_, tail)) => tail.at
    None => return
  }
  if reserved_set(datagram, keys, at, short=false) {
    return self.close(protocol_violation, b"reserved bits set", now)
  }
  guard self.admit(Level::Handshake, frames, now) else { return }
  self.validated = true
  match self.tls {
    Some(tls) => {
      self.initial_gone = true
      self.initial_out.clear()
      self.on_crypto(tls, Level::Handshake, frames, pn, now)
    }
    None => {
      let _ = self.core.on_handshake_frames(frames, pn, self.hs_rx_secret)
    }
  }
  self.on_frames(Level::Handshake, frames, now)
}

///|
fn[A] Session::on_zero_rtt(
  self : Session[A],
  packet : Bytes,
  now : Int64,
) -> Unit raise {
  guard self.zero_rtt_rx is Some(keys) else { return }
  let space = self.core.conn.space(Level::Application)
  let opened : (Array[@frame.Frame], Int64)? = recv_long(
    packet,
    keys,
    largest=space.largest_received(),
  ) catch {
    _ => return self.close(frame_encoding_error, b"", now)
  }
  guard opened is Some((frames, pn)) else { return }
  self.last_rx = now
  guard !space.seen(pn) else { return }
  let at = match @packet.read_header(packet) {
    Some((_, tail)) => tail.at
    None => return
  }
  if reserved_set(packet, keys, at, short=false) {
    return self.close(protocol_violation, b"reserved bits set", now)
  }
  match zero_rtt_fault(frames) {
    Some(fault) => return self.close(fault.code, fault.reason, now)
    None => ()
  }
  self.core.conn.on_packet_received(
    Level::Application,
    pn,
    @packet.payload_elicits_ack(frames),
  )
  self.on_frames(Level::Application, frames, now)
}

///|
fn[A : Eq] Session::on_app(
  self : Session[A],
  datagram : Bytes,
  from : A,
  nonce : Bytes,
  size : Int32,
  now : Int64,
) -> Unit raise {
  guard self.app_rx is Some(keys) else { return }
  if self.tls is Some(tls) && !tls.is_connected() {
    return
  }
  let addressed = datagram[1:1 + self.cid.length()].to_owned()
  let path = self.paths.path_of(addressed)
  let space = self.core.conn.space_on(path, Level::Application)
  let largest = space.largest_received()
  let opened = self.open_app(datagram, keys, largest, path~) catch {
    _ => return self.close(frame_encoding_error, b"", now)
  }
  guard opened is Some((frames, pn)) else {
    self.key_usage.on_open_fail()
    if self.key_usage.integrity_exhausted() {
      self.close(protocol_violation, b"AEAD integrity limit reached", now)
    }
    return
  }
  if self.tls is Some(_) && space.seen(pn) {
    return
  }
  if reserved_set(datagram, keys, 1 + self.cid.length(), short=true) {
    return self.close(protocol_violation, b"reserved bits set", now)
  }
  guard self.admit(Level::Application, frames, now, path~) else { return }
  self.last_rx = now
  space.on_packet_received(pn, @packet.payload_elicits_ack(frames))
  self.qlog.record(
    now,
    @qlog.PacketReceived(
      pn~,
      size=datagram.length(),
      space="1rtt",
      ack_eliciting=@packet.payload_elicits_ack(frames),
    ),
  )
  let frames = if from == self.peer {
    frames
  } else {
    self.on_other_path(frames, pn > largest, from, addressed, nonce, size, now)
  }
  self.ids.heard_on = addressed
  if self.tls is Some(tls) {
    self.feed_crypto(tls, Level::Application, frames, now)
  }
  self.on_frames(Level::Application, frames, now, path~)
}

///|
fn[A] Session::on_frames(
  self : Session[A],
  level : Level,
  frames : Array[@frame.Frame],
  now : Int64,
  path~ : UInt64 = 0UL,
) -> Unit raise {
  let live = self.tls is Some(_)
  for frame in frames {
    if !live {
      self.received.push((level, frame))
    }
    match frame {
      Ack(largest~, ..) | AckEcn(largest~, ..) => {
        self.core.conn.on_ack_received(level, largest.reinterpret_as_int64())
        match level {
          Application => self.sender.on_ack(frame, now)
          _ => self.outbox(level).on_ack(frame)
        }
      }
      PathAck(path_id~, ..) | PathAckEcn(path_id~, ..) =>
        self.on_path_ack(frame, path_id, now)
      ConnectionClose(error_code~, ..) => {
        self.phase = Draining
        self.close_at = now + self.cfg.close_period
        self.out.clear()
        self.events.push(Closed(error_code))
        return
      }
      MaxData(v) => self.sender.on_max_data(v)
      MaxStreamData(id~, max~) => self.sender.on_max_stream_data(id, max)
      Stream(id~, offset~, fin~, data~) if live =>
        self.on_stream(level, id, offset, data, fin, now)
      ResetStream(id~, error_code~, final_size~) if live => {
        self.streams.on_reset(id, final_size) catch {
          e => return self.close(stream_error(e), b"", now)
        }
        self.events.push(Reset(id, error_code))
      }
      StopSending(id~, error_code~) if live =>
        self.events.push(Stopped(id, error_code))
      @frame.Datagram(data~) =>
        if level != Level::Application ||
          self.cfg.max_datagram_frame_size == 0UL {
          return self.close(0x0aUL, b"DATAGRAM not allowed", now)
        } else {
          self.datagrams.push(data)
          if !self.events.contains(Event::Datagram) {
            self.events.push(Event::Datagram)
          }
        }
      PathAbandon(path_id~, ..) => ignore(self.paths.abandon(path_id))
      PathStatus(path_id~, seq~, available~) => {
        if path_id > self.paths.local_max() {
          return self.close(protocol_violation, b"a path never agreed", now)
        }
        ignore(self.paths.on_status(path_id, seq, available))
      }
      MaxPathId(max~) => self.paths.on_max_path_id(max)
      PathNewConnectionId(path_id~, seq~, conn_id~, ..) => {
        if path_id > self.paths.local_max() {
          return self.close(protocol_violation, b"a path never agreed", now)
        }
        ignore(self.paths.on_peer_cid(path_id, seq, conn_id))
      }
      PathRetireConnectionId(path_id~, seq~) =>
        ignore(self.paths.retire_peer_cid(path_id, seq))
      PathCidsBlocked(..) => ()
      NewConnectionId(seq~, retire_prior_to~, conn_id~, reset_token~) if live =>
        self.on_new_id(seq, retire_prior_to, conn_id, reset_token, now)
      RetireConnectionId(seq) if live => self.on_retire_id(seq, now)
      PathChallenge(data) if live =>
        if path == 0UL {
          self.probe([PathResponse(data)], self.peer, self.budget())
        } else {
          ignore(self.send_on(path, [PathResponse(data)], now))
        }
      PathResponse(data) if live =>
        if path == 0UL {
          if self.path.check(data) {
            self.on_path_proven()
          }
        } else {
          ignore(self.paths.prove(path, data))
        }
      _ => ()
    }
  }
  if self.phase == Closing {
    match self.close_frame {
      Some(frame) => self.send(self.close_level, [frame])
      None => ()
    }
    return
  }
  if !live && self.pending is None && self.core.conn.space(level).ack_pending() {
    match self.core.conn.build_ack(level, 0UL) {
      Some(ack) => self.send(level, [ack])
      None => ()
    }
  } else if live && level == Level::Application && path != 0UL {
    match self.ack_on(path, 0UL) {
      Some(ack) => ignore(self.send_on(path, [ack], now))
      None => ()
    }
  }
}

///|
fn[A] Session::on_stream(
  self : Session[A],
  level : Level,
  id : UInt64,
  offset : UInt64,
  data : Bytes,
  fin : Bool,
  now : Int64,
) -> Unit {
  if level != Level::Application {
    return self.close(0x0aUL, b"STREAM outside 1-RTT", now)
  }
  self.streams.accept(id, offset, data, fin~) catch {
    e => return self.close(stream_error(e), b"", now)
  }
  let event = Readable(id)
  if self.streams.streams.contains(id) && !self.events.contains(event) {
    self.events.push(event)
  }
}

///|
fn[A] Session::adopt_peer_params(self : Session[A]) -> Unit {
  let hello = self.core.client_hello()
  guard hello.length() > 0 else { return }
  guard @msg.unframe(hello[:]) is Some((_, body)) else { return }
  guard @msg.read_hello(body[:]) is Some(ch) else { return }
  self.apply_peer_params(of_extensions(ch.extensions[:]))
}
