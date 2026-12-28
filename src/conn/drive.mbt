// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Server TLS-to-QUIC CRYPTO outbox, suite mapping, and transport-parameter construction.

///|
priv struct Outbox {
  mut bytes : Bytes
  mut next : Int32
  lost : Array[(Int32, Int32)]
  flight : Map[Int64, (Int32, Int32)]
  mut deadline : Int64
  mut backoff : Int32
}

///|
fn Outbox::new() -> Outbox {
  { bytes: b"", next: 0, lost: [], flight: Map([]), deadline: 0L, backoff: 0, }
}

///|
fn Outbox::write(self : Outbox, data : Bytes) -> Unit {
  self.bytes = join(self.bytes, data)
}

///|
fn Outbox::take(self : Outbox, room : Int32) -> (Int32, Int32)? {
  guard room > 0 else { return None }
  match self.lost.pop() {
    Some((at, size)) => {
      if size > room {
        self.lost.push((at + room, size - room))
      }
      Some((at, if size > room { room } else { size }))
    }
    None => {
      let left = self.bytes.length() - self.next
      guard left > 0 else { return None }
      let size = if left > room { room } else { left }
      let at = self.next
      self.next = self.next + size
      Some((at, size))
    }
  }
}

///|
fn Outbox::on_ack(self : Outbox, frame : @frame.Frame) -> Unit raise {
  let acked = frame.acked()
  for pn in self.flight.keys().collect() {
    let number = pn.reinterpret_as_uint64()
    if acked.iter().any(r => number >= r.0 && number <= r.1) {
      self.flight.remove(pn)
    }
  }
  if self.flight.length() == 0 {
    self.backoff = 0
  }
}

///|
fn Outbox::tick(self : Outbox, now : Int64, pto : Int64) -> Unit {
  guard self.flight.length() > 0 && now >= self.deadline else { return }
  for run in self.flight.values() {
    self.lost.push(run)
  }
  self.flight.clear()
  self.backoff = self.backoff + 1
  self.deadline = now + (pto << self.backoff)
}

///|
fn Outbox::rewind(self : Outbox) -> Unit {
  self.next = 0
  self.lost.clear()
  self.flight.clear()
  self.backoff = 0
}

///|
fn Outbox::clear(self : Outbox) -> Unit {
  self.bytes = b""
  self.next = 0
  self.lost.clear()
  self.flight.clear()
}

///|
fn suite_of(suite : @record.Suite) -> @crypto.Suite {
  match suite {
    Aes128Gcm => @crypto.suite
    Aes256Gcm => @crypto.aes256
    ChaCha20Poly1305 => @crypto.chacha20
    Aes128Ccm => @crypto.ccm
    Aes128Ccm8 => abort("moonquic: AES-128-CCM-8 was negotiated over QUIC")
  }
}

///|
fn tls_level(level : Level) -> @tls.Level {
  match level {
    Initial => Initial
    Handshake => Handshake
    Application => Application
  }
}

///|
fn declared_base(
  cfg : Config,
  original : Bytes,
  cid : Bytes,
  token : Bytes,
  retry~ : Bytes?,
) -> Bytes {
  let limits = Limits::new(
    idle_timeout=(cfg.idle_timeout / 1000L).reinterpret_as_uint64(),
    data=cfg.initial_max_data,
    stream_data_bidi_local=cfg.initial_max_stream_data,
    stream_data_bidi_remote=cfg.initial_max_stream_data,
    stream_data_uni=cfg.initial_max_stream_data,
    streams_bidi=cfg.streams_bidi,
    streams_uni=cfg.streams_uni,
    max_ack_delay=(cfg.max_ack_delay / 1000L).reinterpret_as_uint64(),
    datagram_frame=cfg.max_datagram_frame_size,
  )
  let params = limits.params()
  params.push({ kind: OriginalDcid, value: original, })
  params.push({ kind: InitialScid, value: cid, })
  if cfg.max_path_id > 0UL {
    params.push(Param::int(InitialMaxPathId, cfg.max_path_id))
  }
  match retry {
    Some(retry) => params.push({ kind: RetryScid, value: retry, })
    None => ()
  }
  params.push({ kind: StatelessResetToken, value: token, })
  encode(params[:])
}

///|
let app_crypto_chunk : Int32 = 1000

///|
fn[A] Session::send_app_crypto(self : Session[A], data : Bytes) -> Unit {
  let mut at = 0
  while at < data.length() {
    let end = if data.length() - at > app_crypto_chunk {
      at + app_crypto_chunk
    } else {
      data.length()
    }
    self.sender.queue_control(
      Crypto(offset=self.app_crypto_at, data=data[at:end].to_owned()),
    )
    self.app_crypto_at = self.app_crypto_at + (end - at).to_uint64()
    at = end
  }
}

///|
fn[A] Session::outbox(self : Session[A], level : Level) -> Outbox {
  match level {
    Initial => self.initial_out
    _ => self.handshake_out
  }
}

///|
fn[A] Session::on_crypto(
  self : Session[A],
  tls : @tls.Conn,
  level : Level,
  frames : Array[@frame.Frame],
  pn : Int64,
  now : Int64,
) -> Unit {
  self.core.conn.on_packet_received(
    level,
    pn,
    @packet.payload_elicits_ack(frames),
  )
  self.feed_crypto(tls, level, frames, now)
}

///|
fn[A] Session::feed_crypto(
  self : Session[A],
  tls : @tls.Conn,
  level : Level,
  frames : Array[@frame.Frame],
  now : Int64,
) -> Unit {
  for frame in frames {
    guard frame is Crypto(offset~, data~) else { continue }
    let ready = self.core.conn.on_crypto_frame(level, offset, data) catch {
      _ => return self.close(crypto_buffer_exceeded, b"", now)
    }
    guard ready.length() > 0 else { continue }
    tls.crypto(tls_level(level), ready[:]) catch {
      @alert.Alert(kind~, ..) =>
        return self.close(
          crypto_error + kind.code().to_uint64(),
          b"TLS alert",
          now,
        )
    }
  }
  self.drain_steps(tls, now)
}
