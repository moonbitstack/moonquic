// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC long packet headers (RFC 9000 §17.2, RFC 9369 §3).

///|
/// QUIC version 1 (RFC 9000 §15).
pub let version1 : UInt32 = 1U

///|
/// QUIC version 2 (RFC 9369 §3).
pub let version2 : UInt32 = 0x6b3343cfU

///|
/// The four long-header packet types (RFC 9000 §17.2).
#derive(Eq, Debug)
pub(all) enum Kind {
  Initial
  ZeroRtt
  Handshake
  Retry
}

///|
/// A long packet header's invariant fields.
#derive(Eq, Debug)
pub(all) struct Long {
  packet_type : Kind
  type_specific : Int32
  version : UInt32
  dcid : Bytes
  scid : Bytes
}

///|
/// The first byte's 2-bit type code for a packet type under `version`.
pub fn Kind::code(self : Kind, version : UInt32) -> Int32 {
  let v1 = match self {
    Initial => 0
    ZeroRtt => 1
    Handshake => 2
    Retry => 3
  }
  if version == version2 {
    (v1 + 1) & 0x03
  } else {
    v1
  }
}

///|
/// The packet type a 2-bit code names under `version`, the inverse of `Kind::code`.
pub fn Kind::of(version : UInt32, code : Int32) -> Kind {
  let base = if version == version2 { (code + 3) & 0x03 } else { code }
  match base {
    0 => Initial
    1 => ZeroRtt
    2 => Handshake
    _ => Retry
  }
}

///|
/// Encode a long header.
pub fn encode_long(h : Long) -> Bytes {
  let first = 0xc0 |
    (h.packet_type.code(h.version) << 4) |
    (h.type_specific & 0x0f)
  let buf = Buffer()
  buf.write_byte(first.to_byte())
  @fixed.write_u32(buf, h.version)
  buf.write_byte(h.dcid.length().to_byte())
  buf.write_bytesview(h.dcid[:])
  buf.write_byte(h.scid.length().to_byte())
  buf.write_bytesview(h.scid[:])
  buf.to_bytes()
}

///|
/// Parse a long header at the start of `b`.
pub fn read_long(b : BytesView) -> (Long, Int32)? {
  if b.length() < 5 {
    return None
  }
  let first = b[0].to_int()
  if (first & 0x80) == 0 {
    return None
  }
  guard @fixed.read_u32(b, at=1) is Some(version) else { return None }
  let packet_type = Kind::of(version, (first >> 4) & 0x03)
  let type_specific = first & 0x0f
  let mut off = 5
  if b.length() < off + 1 {
    return None
  }
  let dcil = b[off].to_int()
  off = off + 1
  if b.length() < off + dcil {
    return None
  }
  let dcid = b[off:off + dcil].to_owned()
  off = off + dcil
  if b.length() < off + 1 {
    return None
  }
  let scil = b[off].to_int()
  off = off + 1
  if b.length() < off + scil {
    return None
  }
  let scid = b[off:off + scil].to_owned()
  off = off + scil
  Some(({ packet_type, type_specific, version, dcid, scid, }, off))
}

///|
/// What follows a long header's invariant part in an Initial, 0-RTT or Handshake packet.
#derive(Eq, Debug)
pub(all) struct Tail {
  token : Bytes
  length : UInt64
  at : Int32
}

///|
/// The header a protected long packet is sealed under.
pub fn Long::header(
  self : Long,
  number : BytesView,
  payload~ : Int32,
  token~ : Bytes = b"",
  fixed~ : Bool = true,
) -> Bytes {
  let h = self
  let first = 0x80 |
    (if fixed { 0x40 } else { 0 }) |
    (h.packet_type.code(h.version) << 4) |
    ((number.length() - 1) & 0x03)
  let buf = Buffer()
  buf.write_byte(first.to_byte())
  @fixed.write_u32(buf, h.version)
  buf.write_byte(h.dcid.length().to_byte())
  buf.write_bytesview(h.dcid[:])
  buf.write_byte(h.scid.length().to_byte())
  buf.write_bytesview(h.scid[:])
  if h.packet_type is Initial {
    buf.write_bytesview(@quic.encode(token.length().to_uint64())[:])
    buf.write_bytesview(token[:])
  }
  buf.write_bytesview(@quic.encode((number.length() + payload).to_uint64())[:])
  buf.write_bytesview(number)
  buf.to_bytes()
}

///|
/// The tail following the invariant header that ended `at` bytes into `b`.
pub fn read_tail(h : Long, b : BytesView, at : Int32) -> Tail? {
  if h.packet_type is Retry {
    return None
  }
  let mut off = at
  let mut token = b""
  if h.packet_type is Initial {
    guard @quic.decode(b[off:]) is Some((n, used)) else { return None }
    off = off + used
    let n = n.to_int()
    if n < 0 || b.length() < off + n {
      return None
    }
    token = b[off:off + n].to_owned()
    off = off + n
  }
  guard @quic.decode(b[off:]) is Some((length, used)) else { return None }
  Some({ token, length, at: off + used, })
}

///|
/// A long header and its tail in one read.
pub fn read_header(b : BytesView) -> (Long, Tail)? {
  guard read_long(b) is Some((h, at)) else { return None }
  match read_tail(h, b, at) {
    Some(tail) => Some((h, tail))
    None => None
  }
}

///|
/// A Retry packet (RFC 9000 §17.2.5).
pub fn retry(h : Long, token~ : Bytes, tag~ : Bytes) -> Bytes {
  let buf = Buffer()
  buf.write_bytesview(encode_long(h)[:])
  buf.write_bytesview(token[:])
  buf.write_bytesview(tag[:])
  buf.to_bytes()
}

///|
/// A Retry packet's header, token and integrity tag.
pub fn read_retry(b : BytesView) -> (Long, Bytes, Bytes)? {
  guard read_long(b) is Some((h, at)) else { return None }
  guard h.packet_type is Retry else { return None }
  if b.length() < at + 16 {
    return None
  }
  let split = b.length() - 16
  Some((h, b[at:split].to_owned(), b[split:].to_owned()))
}

///|
/// A Version Negotiation packet (RFC 9000 §17.2.1).
pub fn versions(
  dcid~ : Bytes,
  scid~ : Bytes,
  offered : ArrayView[UInt32],
  first~ : Int32 = 0x80,
) -> Bytes {
  let buf = Buffer()
  buf.write_byte((first | 0x80).to_byte())
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x00')
  buf.write_byte(b'\x00')
  buf.write_byte(dcid.length().to_byte())
  buf.write_bytesview(dcid[:])
  buf.write_byte(scid.length().to_byte())
  buf.write_bytesview(scid[:])
  for v in offered {
    @fixed.write_u32(buf, v)
  }
  buf.to_bytes()
}

///|
/// The connection IDs and offered versions a Version Negotiation packet carries.
pub fn read_versions(b : BytesView) -> (Bytes, Bytes, Array[UInt32])? {
  guard read_long(b) is Some((h, at)) else { return None }
  if h.version != 0 {
    return None
  }
  let rest = b.length() - at
  if rest < 0 || rest % 4 != 0 {
    return None
  }
  let offered : Array[UInt32] = []
  for i = at; i < b.length(); i = i + 4 {
    guard @fixed.read_u32(b, at=i) is Some(v) else { break }
    offered.push(v)
  }
  Some((h.dcid, h.scid, offered))
}

///|
pub extend Long with Debug::{to_repr}

///|
pub extend Long with Eq::{not_equal, equal}

///|
pub extend Kind with Debug::{to_repr}

///|
pub extend Kind with Eq::{not_equal, equal}

///|
pub extend Tail with Debug::{to_repr}

///|
pub extend Tail with Eq::{not_equal, equal}
