// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC short packet headers (RFC 9000 §17.3) and packet payloads (RFC 9000 §12.4).

///|
/// A short header's fields.
#derive(Eq, Debug)
pub(all) struct Short {
  spin : Bool
  key_phase : Bool
  pn_length : Int32
  dcid : Bytes
}

///|
/// Encode a short header with fixed bit set to `1`.
pub fn encode_short(h : Short) -> Bytes {
  encode_short_with(h, fixed=true)
}

///|
/// Encode a short header with an explicit fixed bit (RFC 9287 `grease_quic_bit`).
pub fn encode_short_with(h : Short, fixed~ : Bool = true) -> Bytes {
  let first = (if fixed { 0x40 } else { 0 }) |
    (if h.spin { 0x20 } else { 0 }) |
    (if h.key_phase { 0x04 } else { 0 }) |
    ((h.pn_length - 1) & 0x03)
  let buf = Buffer()
  buf.write_byte(first.to_byte())
  buf.write_bytesview(h.dcid[:])
  buf.to_bytes()
}

///|
/// Parse a short header at the start of `b`, given the expected destination CID length.
pub fn read_short(b : BytesView, dcid_len : Int32) -> (Short, Int32)? {
  if b.length() < 1 + dcid_len {
    return None
  }
  let first = b[0].to_int()
  if (first & 0x80) != 0 {
    return None
  }
  let spin = (first & 0x20) != 0
  let key_phase = (first & 0x04) != 0
  let pn_length = (first & 0x03) + 1
  let dcid = b[1:1 + dcid_len].to_owned()
  Some(({ spin, key_phase, pn_length, dcid, }, 1 + dcid_len))
}

///|
/// The header a protected 1-RTT packet is sealed under (RFC 9000 §17.3).
pub fn Short::header(
  self : Short,
  number : BytesView,
  fixed~ : Bool = true,
) -> Bytes {
  let buf = Buffer()
  buf.write_bytesview(
    encode_short_with({ ..self, pn_length: number.length(), }, fixed~)[:],
  )
  buf.write_bytesview(number)
  buf.to_bytes()
}

///|
/// A truncated or unparsable frame in a packet payload.
#derive(Eq)
pub(all) suberror Refused {
  Malformed(String)
}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
/// A refused payload prints as the fault it is.
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Malformed(m) => logger.write_string("Malformed(" + m + ")")
  }
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(_self) {
  @moonward.ErrorClass::Refused
}

///|
pub extend Refused with Show::{to_string, output}

///|
/// Encode a list of frames into a packet payload.
pub fn payload(frames : Array[@frame.Frame]) -> Bytes {
  let buf = Buffer()
  for frame in frames {
    buf.write_bytesview(@frame.encode(frame))
  }
  buf.to_bytes()
}

///|
/// Parse a decrypted packet payload into its frames, consuming the whole payload.
pub fn read_payload(payload : Bytes) -> Array[@frame.Frame] raise Refused {
  let frames : Array[@frame.Frame] = []
  let view = payload[:]
  let mut off = 0
  while off < view.length() {
    let pair = @frame.decode(view[off:]) catch {
      _ => raise Malformed("truncated or unknown frame in payload")
    }
    let (frame, consumed) = pair
    if consumed <= 0 {
      raise Malformed("frame consumed no bytes")
    }
    frames.push(frame)
    off += consumed
  }
  frames
}

///|
/// Whether a payload's frames make the packet ack-eliciting.
pub fn payload_elicits_ack(frames : Array[@frame.Frame]) -> Bool {
  for frame in frames {
    if @frame.elicits_ack(frame) {
      return true
    }
  }
  false
}

///|
/// Pad `payload` out to at least `min_size` bytes with PADDING frames.
pub fn pad(payload : Bytes, min_size : Int32) -> Bytes {
  if payload.length() >= min_size {
    return payload
  }
  let buf = Buffer()
  buf.write_bytesview(payload)
  for _i = payload.length(); _i < min_size; _i = _i + 1 {
    buf.write_byte(0)
  }
  buf.to_bytes()
}

///|
pub extend Short with Debug::{to_repr}

///|
pub extend Short with Eq::{not_equal, equal}
