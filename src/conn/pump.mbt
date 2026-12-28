// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Client outbound datagram pump and inbound packet demultiplexer.

///|
pub fn Client::poll_out(self : Client, now : Int64) -> Array[Bytes] {
  self.at = now
  let out : Array[Bytes] = []
  match self.phase {
    Closing => {
      if now < self.close_at {
        match self.close_frame {
          Some(frame) => {
            let pn = self.core.next_packet_number(self.close_level)
            out.push(self.seal_level(self.close_level, pn, [frame]))
          }
          None => ()
        }
      }
      return out
    }
    Draining => return out
    Active => ()
  }
  if !self.initial_gone {
    while true {
      match self.handshake_packet(now, Level::Initial) {
        Some(packet) => out.push(packet)
        None => break
      }
    }
  }
  if !self.handshake_gone && self.hs_tx is Some(_) {
    while true {
      match self.handshake_packet(now, Level::Handshake) {
        Some(packet) => out.push(packet)
        None => break
      }
    }
    self.initial_gone = true
    self.initial_out.clear()
  }
  for packet in self.probes {
    out.push(packet)
  }
  self.probes.clear()
  if !self.tls.is_connected() {
    self.zero_rtt_packets(now, out)
  }
  if self.tls.is_connected() {
    while true {
      let space = self.core.space(Level::Application)
      let ack = if space.ack_pending() { space.build_ack(0UL) } else { None }
      let next = self.sender.poll_send(now) catch { _ => None }
      match next {
        Some((pn, frames)) => {
          space.advance_past(pn)
          let all = match ack {
            Some(a) => [a, ..frames]
            None => frames
          }
          out.push(self.seal_app(pn, all))
        }
        None => {
          match ack {
            Some(a) => {
              let pn = space.next_packet_number()
              self.sender.advance_past(pn)
              out.push(self.seal_app(pn, [a]))
            }
            None => ()
          }
          break
        }
      }
    }
  }
  if out.length() > 0 {
    self.last_tx = now
  }
  out
}

///|
fn Client::handshake_packet(
  self : Client,
  now : Int64,
  level : Level,
) -> Bytes? {
  let space = self.core.space(level)
  let frames : Array[@frame.Frame] = []
  if space.ack_pending() {
    if space.build_ack(0UL) is Some(ack) {
      frames.push(ack)
    }
  }
  let outbox = if level == Level::Initial {
    self.initial_out
  } else {
    self.handshake_out
  }
  let room = crypto_room(
    self.dcid,
    self.scid,
    self.token,
    level == Level::Handshake,
  )
  let run = outbox.take(room)
  if run is Some((at, size)) {
    frames.push(
      Crypto(offset=at.to_uint64(), data=outbox.bytes[at:at + size].to_owned()),
    )
  }
  guard frames.length() > 0 else { return None }
  let pn = self.core.next_packet_number(level)
  if run is Some(sent) {
    outbox.flight[pn] = sent
    outbox.deadline = now + self.sender.recovery.pto()
  }
  Some(self.seal_level(level, pn, frames))
}

///|
fn Client::seal_level(
  self : Client,
  level : Level,
  pn : Int64,
  frames : Array[@frame.Frame],
) -> Bytes {
  match level {
    Initial => {
      let payload = @packet.payload(frames)
      let build = body => {
        seal_long(
          Initial,
          self.version,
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
    Handshake =>
      match self.hs_tx {
        Some(keys) =>
          send_long(
            Handshake,
            self.version,
            self.dcid,
            self.scid,
            pn,
            4,
            frames,
            keys,
          )
        None => b""
      }
    Application =>
      match self.app_tx {
        Some(keys) =>
          send_short(self.dcid, pn, 4, frames, keys, key_phase=self.key_phase)
        None => b""
      }
  }
}

///|
fn Client::zero_rtt_packets(
  self : Client,
  now : Int64,
  out : Array[Bytes],
) -> Unit {
  guard self.zero_rtt_tx is Some(keys) && !self.zero_rejected else { return }
  let space = self.core.space(Level::Application)
  while true {
    let next = self.sender.poll_send(now, zero=true) catch { _ => None }
    match next {
      Some((pn, frames)) => {
        space.advance_past(pn)
        out.push(
          send_zero_rtt(
            self.dcid,
            self.scid,
            pn,
            4,
            frames,
            keys,
            version=self.sent_version,
          ),
        )
        self.zero_sent = true
      }
      None => break
    }
  }
}

///|
fn Client::seal_app(
  self : Client,
  pn : Int64,
  frames : Array[@frame.Frame],
) -> Bytes {
  match self.app_tx {
    Some(keys) => {
      let pkt = send_short(
        self.dcid,
        pn,
        4,
        frames,
        keys,
        key_phase=self.key_phase,
      )
      self.qlog.record(
        self.at,
        @qlog.PacketSent(
          pn~,
          size=pkt.length(),
          space="1rtt",
          ack_eliciting=@packet.payload_elicits_ack(frames),
        ),
      )
      pkt
    }
    None => b""
  }
}

///|
fn Client::send_level(self : Client) -> Level {
  if self.app_tx is Some(_) {
    Level::Application
  } else if self.hs_tx is Some(_) {
    Level::Handshake
  } else {
    Level::Initial
  }
}

///|
pub fn Client::recv(self : Client, datagram : Bytes, now : Int64) -> Unit raise {
  self.recv_on(0UL, datagram, now)
}

///|
pub fn Client::recv_on(
  self : Client,
  path : UInt64,
  datagram : Bytes,
  now : Int64,
) -> Unit raise {
  self.at = now
  if self.phase == Draining {
    return
  }
  let mut at = 0
  while at < datagram.length() {
    let view = datagram[at:]
    guard view.length() > 0 else { break }
    if (view[0].to_int() & 0x80) == 0 {
      guard self.app_rx is Some(keys) else { break }
      let space = self.core.space_on(path, Level::Application)
      let opened = self.open_app(
        view.to_owned(),
        keys,
        space.largest_received(),
        path~,
      ) catch {
        _ => return self.close(frame_encoding_error, b"", now)
      }
      guard opened is Some((frames, pn)) else {
        if self.known_reset(view) {
          self.events.push(Closed(0UL))
        }
        break
      }
      if reserved_set(view.to_owned(), keys, 1 + self.scid.length(), short=true) {
        return self.close(protocol_violation, b"reserved bits set", now)
      }
      match
        frames_fault(
          Level::Application,
          frames,
          self.standing(Level::Application, path~),
        ) {
        Some(fault) => return self.close(fault.code, fault.reason, now)
        None => ()
      }
      match
        path_ack_fault(frames, p => {
          self.core.space_on(p, Level::Application).issued()
        }) {
        Some(fault) => return self.close(fault.code, fault.reason, now)
        None => ()
      }
      space.on_packet_received(pn, @packet.payload_elicits_ack(frames))
      self.qlog.record(
        now,
        @qlog.PacketReceived(
          pn~,
          size=view.length(),
          space="1rtt",
          ack_eliciting=@packet.payload_elicits_ack(frames),
        ),
      )
      self.on_app_frames(frames, now, path~)
      break
    }
    guard @packet.read_long(view) is Some((h, _)) else { break }
    if h.version == 0U {
      self.on_versions(view, h)
      break
    }
    if !self.accepts(h.version) {
      break
    }
    if h.packet_type is Retry {
      self.on_retry(view.to_owned(), h)
      break
    }
    guard @packet.read_header(view) is Some((_, tail)) else { break }
    let size = tail.at + tail.length.to_int()
    guard size <= view.length() else { break }
    let packet = view[0:size].to_owned()
    at = at + size
    match h.packet_type {
      Initial =>
        match self.initial_rx_for(h.version) {
          Some(keys) => self.on_long(Level::Initial, h, packet, keys, now)
          None => ()
        }
      Handshake =>
        match self.hs_rx {
          Some(keys) => self.on_long(Level::Handshake, h, packet, keys, now)
          None => ()
        }
      _ => ()
    }
  }
}
