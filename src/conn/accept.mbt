// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Session key installation, parameter adoption, send/seal/close, and datagram entry.

///|
pub fn[A] Session::install_handshake_keys(
  self : Session[A],
  client_secret : Bytes,
  server_secret : Bytes,
) -> Unit {
  self.hs_rx = Some(
    @crypto.Keys::of(client_secret[:], suite=self.suite, version=self.constants),
  )
  self.hs_rx_secret = client_secret
  self.hs_tx = Some(
    @crypto.Keys::of(server_secret[:], suite=self.suite, version=self.constants),
  )
}

///|
pub fn[A] Session::install_app_keys(
  self : Session[A],
  client_secret : Bytes,
  server_secret : Bytes,
) -> Unit {
  self.app_rx = Some(
    @crypto.Keys::of(client_secret[:], suite=self.suite, version=self.constants),
  )
  self.app_rx_secret = client_secret
  self.app_tx = Some(
    @crypto.Keys::of(server_secret[:], suite=self.suite, version=self.constants),
  )
  self.app_tx_secret = server_secret
}

///|
pub fn[A] Session::install_zero_rtt(
  self : Session[A],
  keys : @crypto.Keys,
) -> Unit {
  self.zero_rtt_rx = Some(keys)
}

///|
pub fn[A] Session::apply_peer_params(
  self : Session[A],
  params : Array[Param],
) -> Unit {
  let peer = Limits::read(params[:])
  if find(params[:], MaxIdleTimeout) is Some(_) {
    self.idle_timeout = idle_timeout(
      self.cfg.idle_timeout,
      peer.idle_timeout.reinterpret_as_int64() * 1000L,
    )
  }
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
}

///|
pub fn[A] Session::send_level(self : Session[A]) -> Level {
  if self.app_tx is Some(_) {
    Level::Application
  } else if self.hs_tx is Some(_) {
    Level::Handshake
  } else {
    Level::Initial
  }
}

///|
pub fn[A] Session::send(
  self : Session[A],
  level : Level,
  frames : Array[@frame.Frame],
) -> Unit {
  let pn = self.core.conn.next_packet_number(level)
  if level == Level::Application {
    self.sender.advance_past(pn)
  }
  self.emit(level, frames, pn)
}

///|
fn[A] Session::emit(
  self : Session[A],
  level : Level,
  frames : Array[@frame.Frame],
  pn : Int64,
) -> Unit {
  let payload = @packet.payload(frames)
  let build = p => self.seal(level, p, pn)
  let pkt = if level == Level::Initial && @packet.payload_elicits_ack(frames) {
    pad(payload, build, min_datagram)
  } else {
    build(payload)
  }
  self.out.push(pkt)
  self.qlog.record(
    self.last_rx,
    @qlog.PacketSent(
      pn~,
      size=pkt.length(),
      space=match level {
        Initial => "initial"
        Handshake => "handshake"
        Application => "1rtt"
      },
      ack_eliciting=@packet.payload_elicits_ack(frames),
    ),
  )
}

///|
fn[A] Session::seal(
  self : Session[A],
  level : Level,
  payload : Bytes,
  pn : Int64,
) -> Bytes {
  match level {
    Initial =>
      seal_long(
        Initial,
        self.version,
        self.peer_cid,
        self.cid,
        pn,
        4,
        payload,
        self.core.reply_keys,
      )
    Handshake => {
      guard self.hs_tx is Some(k) else { return b"" }
      seal_long(
        Handshake,
        self.version,
        self.peer_cid,
        self.cid,
        pn,
        4,
        payload,
        k,
      )
    }
    Application => {
      guard self.app_tx is Some(k) else { return b"" }
      self.key_usage.on_encrypt()
      let pn_bytes = @packet.number(pn, None, size=4)
      let h : @packet.Short = {
        spin: false,
        key_phase: self.key_phase,
        pn_length: 4,
        dcid: self.peer_cid,
      }
      k.seal(h.header(pn_bytes[:])[:], payload[:], number=pn)
    }
  }
}

///|
pub fn[A] Session::queue_stream(
  self : Session[A],
  id : UInt64,
  bytes : Bytes,
) -> Unit {
  self.sender.queue_stream(id, bytes)
}

///|
pub fn[A] Session::take_received(
  self : Session[A],
) -> Array[(Level, @frame.Frame)] {
  let out = self.received.copy()
  self.received.clear()
  out
}

///|
pub fn[A] Session::close(
  self : Session[A],
  error_code : UInt64,
  reason : Bytes,
  now : Int64,
  application~ : Bool = false,
) -> Unit {
  guard self.phase == Active else { return }
  let frame = @frame.ConnectionClose(
    error_code~,
    frame_type=if application { None } else { Some(0UL) },
    reason~,
  )
  self.phase = Closing
  self.events.push(Closed(error_code))
  self.close_frame = Some(frame)
  self.close_level = self.send_level()
  self.close_at = now + self.cfg.close_period
  self.out.clear()
  self.send(self.close_level, [frame])
}

///|
fn[A] Session::next_datagram(self : Session[A], now : Int64) -> Bytes? raise {
  guard self.phase != Draining else { return None }
  if self.out.length() == 0 {
    self.fill(now)
  }
  guard self.out.length() > 0 else { return None }
  let datagram = self.out[0]
  guard self.can_send(datagram.length()) else { return None }
  let _ = self.out.remove(0)
  self.tx = self.tx + datagram.length().to_int64()
  Some(datagram)
}

///|
fn[A] Session::fill(self : Session[A], now : Int64) -> Unit raise {
  guard self.phase == Active else { return }
  if self.tls is Some(_) || self.pending is Some(_) {
    return self.assemble(now)
  }
  guard self.app_tx is Some(_) else { return }
  match self.sender.poll_send(now) {
    Some((pn, frames)) => {
      self.core.conn.space(Level::Application).advance_past(pn)
      self.emit(Level::Application, frames, pn)
    }
    None => ()
  }
}

///|
fn[A : Eq] Session::on_datagram(
  self : Session[A],
  datagram : Bytes,
  from : A,
  nonce : Bytes,
  now : Int64,
) -> Unit raise {
  if from == self.peer {
    self.rx = self.rx + datagram.length().to_int64()
  }
  self.packets = self.packets + 1
  let mut at = 0
  while at < datagram.length() && self.phase != Draining {
    let view = datagram[at:]
    if (view[0].to_int() & 0x80) == 0 {
      self.on_app(view.to_owned(), from, nonce, datagram.length(), now)
      break
    }
    guard @packet.read_header(view) is Some((h, tail)) else { break }
    let size = tail.at + tail.length.to_int()
    guard size <= view.length() else { break }
    let packet = view[0:size].to_owned()
    at = at + size
    match h.packet_type {
      @packet.Kind::Initial => self.on_initial(packet, now)
      @packet.Kind::Handshake => self.on_handshake(packet, now)
      @packet.Kind::ZeroRtt => self.on_zero_rtt(packet, now)
      _ => ()
    }
  }
}
