// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC header protection and packet seal/open (RFC 9001 §5.3–§5.4).

///|
/// The header-protection mask for a ciphertext sample (RFC 9001 §5.4.2).
pub fn Keys::mask(self : Keys, sample : BytesView) -> Bytes {
  (self.suite.mask)(self.hp, sample)
}

///|
fn masked(first : Int32) -> Int32 {
  if (first & 0x80) != 0 {
    0x0f
  } else {
    0x1f
  }
}

///|
/// Apply header protection (RFC 9001 §5.4.1).
pub fn Keys::protect(
  self : Keys,
  packet : BytesView,
  at~ : Int32,
  size~ : Int32,
) -> Bytes {
  let mask = self.mask(packet[at + 4:at + 4 + sample])
  let out = bytes(packet)
  out[0] = out[0] ^ (mask[0].to_int() & masked(out[0]))
  for i = 0; i < size; i = i + 1 {
    out[at + i] = out[at + i] ^ mask[1 + i].to_int()
  }
  pack(out)
}

///|
/// Remove header protection (RFC 9001 §5.4.1).
pub fn Keys::unprotect(
  self : Keys,
  packet : BytesView,
  at~ : Int32,
) -> (Bytes, Int32) {
  let mask = self.mask(packet[at + 4:at + 4 + sample])
  let first = packet[0].to_int() ^
    (mask[0].to_int() & masked(packet[0].to_int()))
  let size = (first & 0x03) + 1
  let out = bytes(packet)
  out[0] = first
  for i = 0; i < size; i = i + 1 {
    out[at + i] = out[at + i] ^ mask[1 + i].to_int()
  }
  (pack(out), size)
}

///|
/// Seal a packet payload under `header` and apply header protection.
pub fn Keys::seal(
  self : Keys,
  header : BytesView,
  payload : BytesView,
  number~ : Int64,
  path~ : UInt64 = 0UL,
) -> Bytes {
  let size = (header[0].to_int() & 0x03) + 1
  let body = (self.suite.aead)(self.key).seal(
    nonce=self.nonce_at(path, number)[:],
    plain=payload,
    aad=header,
  )
  let buf = Buffer()
  buf.write_bytesview(header)
  buf.write_bytesview(body)
  self.protect(buf.to_bytes()[:], at=header.length() - size, size~)
}

///|
/// Open a received protected packet: remove header protection, recover PN, and AEAD-open.
pub fn Keys::open(
  self : Keys,
  packet : BytesView,
  largest~ : Int64,
  at? : Int32,
  path~ : UInt64 = 0UL,
) -> (Bytes, Int64)? {
  let long = packet.length() > 0 && (packet[0].to_int() & 0x80) != 0
  let tail = if long { @packet.read_header(packet) } else { None }
  let at = match at {
    Some(at) => at
    None =>
      match tail {
        Some((_, t)) => t.at
        None => return None
      }
  }
  if at < 0 || packet.length() < at + 4 + sample {
    return None
  }
  let (recovered, size) = self.unprotect(packet, at~)
  let truncated = @fixed.read_uint(recovered[:], at~, size~)
    .unwrap()
    .reinterpret_as_int64()
  let number = @packet.read_number(largest, truncated, size * 8)
  let from = at + size
  let stop = match tail {
    Some((_, t)) => t.at + t.length.to_int()
    None => recovered.length()
  }
  if from > stop || stop > recovered.length() {
    return None
  }
  let plain = (self.suite.aead)(self.key).open(
    nonce=self.nonce_at(path, number)[:],
    cipher=recovered[from:stop],
    aad=recovered[0:from],
  ) catch {
    _ => return None
  }
  Some((plain, number))
}

///|
fn bytes(b : BytesView) -> Array[Int32] {
  let out = Array::make(b.length(), 0)
  for i = 0; i < b.length(); i = i + 1 {
    out[i] = b[i].to_int()
  }
  out
}

///|
fn pack(out : Array[Int32]) -> Bytes {
  let buf = Buffer()
  for v in out {
    buf.write_byte(v.to_byte())
  }
  buf.to_bytes()
}
