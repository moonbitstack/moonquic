// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Write an ACK frame's body — Largest Acknowledged, ACK Delay, the range count, First ACK
/// Range, then the `(Gap, ACK Range Length)` pairs.
fn write_ack(
  buf : Buffer,
  largest : UInt64,
  delay : UInt64,
  first_range : UInt64,
  ranges : Array[(UInt64, UInt64)],
) -> Unit {
  buf.write_bytesview(@quic.encode(largest)[:])
  buf.write_bytesview(@quic.encode(delay)[:])
  buf.write_bytesview(@quic.encode(ranges.length().to_uint64())[:])
  buf.write_bytesview(@quic.encode(first_range)[:])
  for r in ranges {
    let (gap, len) = r
    buf.write_bytesview(@quic.encode(gap)[:])
    buf.write_bytesview(@quic.encode(len)[:])
  }
}

///|
/// Encode a frame to its wire bytes.
pub fn encode(f : Frame) -> Bytes {
  let buf = Buffer()
  match f {
    Padding(n) =>
      for _i = 0; _i < n; _i = _i + 1 {
        buf.write_byte(b'\x00')
      }
    Ping => buf.write_bytesview(@quic.encode(1UL)[:])
    Crypto(offset~, data~) => {
      buf.write_bytesview(@quic.encode(6UL)[:])
      buf.write_bytesview(@quic.encode(offset)[:])
      buf.write_bytesview(@quic.encode(data.length().to_uint64())[:])
      buf.write_bytesview(data[:])
    }
    Stream(id~, offset~, fin~, data~) => {
      let type_byte = 0x0e | (if fin { 1 } else { 0 })
      buf.write_bytesview(@quic.encode(type_byte.to_uint64())[:])
      buf.write_bytesview(@quic.encode(id)[:])
      buf.write_bytesview(@quic.encode(offset)[:])
      buf.write_bytesview(@quic.encode(data.length().to_uint64())[:])
      buf.write_bytesview(data[:])
    }
    Datagram(data~) => {
      buf.write_bytesview(@quic.encode(0x31UL)[:])
      buf.write_bytesview(@quic.encode(data.length().to_uint64())[:])
      buf.write_bytesview(data[:])
    }
    Ack(largest~, delay~, first_range~, ranges~) => {
      buf.write_bytesview(@quic.encode(2UL)[:])
      write_ack(buf, largest, delay, first_range, ranges)
    }
    AckEcn(largest~, delay~, first_range~, ranges~, ect0~, ect1~, ce~) => {
      buf.write_bytesview(@quic.encode(3UL)[:])
      write_ack(buf, largest, delay, first_range, ranges)
      buf.write_bytesview(@quic.encode(ect0)[:])
      buf.write_bytesview(@quic.encode(ect1)[:])
      buf.write_bytesview(@quic.encode(ce)[:])
    }
    ResetStream(id~, error_code~, final_size~) => {
      buf.write_bytesview(@quic.encode(4UL)[:])
      buf.write_bytesview(@quic.encode(id)[:])
      buf.write_bytesview(@quic.encode(error_code)[:])
      buf.write_bytesview(@quic.encode(final_size)[:])
    }
    StopSending(id~, error_code~) => {
      buf.write_bytesview(@quic.encode(5UL)[:])
      buf.write_bytesview(@quic.encode(id)[:])
      buf.write_bytesview(@quic.encode(error_code)[:])
    }
    NewToken(token~) => {
      buf.write_bytesview(@quic.encode(7UL)[:])
      buf.write_bytesview(@quic.encode(token.length().to_uint64())[:])
      buf.write_bytesview(token[:])
    }
    MaxData(v) => {
      buf.write_bytesview(@quic.encode(0x10UL)[:])
      buf.write_bytesview(@quic.encode(v)[:])
    }
    MaxStreamData(id~, max~) => {
      buf.write_bytesview(@quic.encode(0x11UL)[:])
      buf.write_bytesview(@quic.encode(id)[:])
      buf.write_bytesview(@quic.encode(max)[:])
    }
    MaxStreams(bidi~, max~) => {
      buf.write_bytesview(@quic.encode(if bidi { 0x12UL } else { 0x13UL })[:])
      buf.write_bytesview(@quic.encode(max)[:])
    }
    DataBlocked(v) => {
      buf.write_bytesview(@quic.encode(0x14UL)[:])
      buf.write_bytesview(@quic.encode(v)[:])
    }
    StreamDataBlocked(id~, max~) => {
      buf.write_bytesview(@quic.encode(0x15UL)[:])
      buf.write_bytesview(@quic.encode(id)[:])
      buf.write_bytesview(@quic.encode(max)[:])
    }
    StreamsBlocked(bidi~, max~) => {
      buf.write_bytesview(@quic.encode(if bidi { 0x16UL } else { 0x17UL })[:])
      buf.write_bytesview(@quic.encode(max)[:])
    }
    NewConnectionId(seq~, retire_prior_to~, conn_id~, reset_token~) => {
      buf.write_bytesview(@quic.encode(0x18UL)[:])
      buf.write_bytesview(@quic.encode(seq)[:])
      buf.write_bytesview(@quic.encode(retire_prior_to)[:])
      buf.write_byte(conn_id.length().to_byte())
      buf.write_bytesview(conn_id[:])
      buf.write_bytesview(reset_token[:])
    }
    RetireConnectionId(seq) => {
      buf.write_bytesview(@quic.encode(0x19UL)[:])
      buf.write_bytesview(@quic.encode(seq)[:])
    }
    PathChallenge(data) => {
      buf.write_bytesview(@quic.encode(0x1aUL)[:])
      buf.write_bytesview(data[:])
    }
    PathResponse(data) => {
      buf.write_bytesview(@quic.encode(0x1bUL)[:])
      buf.write_bytesview(data[:])
    }
    HandshakeDone => buf.write_bytesview(@quic.encode(0x1eUL)[:])
    ImmediateAck => buf.write_bytesview(@quic.encode(0x1fUL)[:])
    AckFrequency(seq~, tolerance~, max_delay~, reordering~) => {
      buf.write_bytesview(@quic.encode(0xafUL)[:])
      buf.write_bytesview(@quic.encode(seq)[:])
      buf.write_bytesview(@quic.encode(tolerance)[:])
      buf.write_bytesview(@quic.encode(max_delay)[:])
      buf.write_bytesview(@quic.encode(reordering)[:])
    }
    PathAck(path_id~, largest~, delay~, first_range~, ranges~) => {
      buf.write_bytesview(@quic.encode(0x3eUL)[:])
      buf.write_bytesview(@quic.encode(path_id)[:])
      write_ack(buf, largest, delay, first_range, ranges)
    }
    PathAckEcn(
      path_id~,
      largest~,
      delay~,
      first_range~,
      ranges~,
      ect0~,
      ect1~,
      ce~,
    ) => {
      buf.write_bytesview(@quic.encode(0x3fUL)[:])
      buf.write_bytesview(@quic.encode(path_id)[:])
      write_ack(buf, largest, delay, first_range, ranges)
      buf.write_bytesview(@quic.encode(ect0)[:])
      buf.write_bytesview(@quic.encode(ect1)[:])
      buf.write_bytesview(@quic.encode(ce)[:])
    }
    PathAbandon(path_id~, error_code~) => {
      buf.write_bytesview(@quic.encode(0x3e75UL)[:])
      buf.write_bytesview(@quic.encode(path_id)[:])
      buf.write_bytesview(@quic.encode(error_code)[:])
    }
    PathStatus(path_id~, seq~, available~) => {
      buf.write_bytesview(
        @quic.encode(if available { 0x3e77UL } else { 0x3e76UL })[:],
      )
      buf.write_bytesview(@quic.encode(path_id)[:])
      buf.write_bytesview(@quic.encode(seq)[:])
    }
    PathNewConnectionId(
      path_id~,
      seq~,
      retire_prior_to~,
      conn_id~,
      reset_token~,
    ) => {
      buf.write_bytesview(@quic.encode(0x3e78UL)[:])
      buf.write_bytesview(@quic.encode(path_id)[:])
      buf.write_bytesview(@quic.encode(seq)[:])
      buf.write_bytesview(@quic.encode(retire_prior_to)[:])
      buf.write_byte(conn_id.length().to_byte())
      buf.write_bytesview(conn_id[:])
      buf.write_bytesview(reset_token[:])
    }
    PathRetireConnectionId(path_id~, seq~) => {
      buf.write_bytesview(@quic.encode(0x3e79UL)[:])
      buf.write_bytesview(@quic.encode(path_id)[:])
      buf.write_bytesview(@quic.encode(seq)[:])
    }
    MaxPathId(max~) => {
      buf.write_bytesview(@quic.encode(0x3e7aUL)[:])
      buf.write_bytesview(@quic.encode(max)[:])
    }
    PathsBlocked(max~) => {
      buf.write_bytesview(@quic.encode(0x3e7bUL)[:])
      buf.write_bytesview(@quic.encode(max)[:])
    }
    PathCidsBlocked(path_id~, next~) => {
      buf.write_bytesview(@quic.encode(0x3e7cUL)[:])
      buf.write_bytesview(@quic.encode(path_id)[:])
      buf.write_bytesview(@quic.encode(next)[:])
    }
    ConnectionClose(error_code~, frame_type~, reason~) => {
      match frame_type {
        Some(ft) => {
          buf.write_bytesview(@quic.encode(0x1cUL)[:])
          buf.write_bytesview(@quic.encode(error_code)[:])
          buf.write_bytesview(@quic.encode(ft)[:])
        }
        None => {
          buf.write_bytesview(@quic.encode(0x1dUL)[:])
          buf.write_bytesview(@quic.encode(error_code)[:])
        }
      }
      buf.write_bytesview(@quic.encode(reason.length().to_uint64())[:])
      buf.write_bytesview(reason[:])
    }
  }
  buf.to_bytes()
}

///|
/// Parse an ACK frame's body starting at `start` in `b`.
fn read_ack(
  b : BytesView,
  start : Int32,
) -> (UInt64, UInt64, UInt64, Array[(UInt64, UInt64)], Int32)? {
  let mut off = start
  guard @quic.decode(b[off:]) is Some((largest, l1)) else { return None }
  off = off + l1
  guard @quic.decode(b[off:]) is Some((delay, l2)) else { return None }
  off = off + l2
  guard @quic.decode(b[off:]) is Some((count, l3)) else { return None }
  off = off + l3
  guard @quic.decode(b[off:]) is Some((first_range, l4)) else { return None }
  off = off + l4
  let ranges : Array[(UInt64, UInt64)] = []
  for _i = 0; _i < count.to_int(); _i = _i + 1 {
    guard @quic.decode(b[off:]) is Some((gap, lg)) else { return None }
    off = off + lg
    guard @quic.decode(b[off:]) is Some((rlen, lr)) else { return None }
    off = off + lr
    ranges.push((gap, rlen))
  }
  Some((largest, delay, first_range, ranges, off))
}

///|
/// Read one frame at the start of `b`, returning it and the bytes it occupied, or raise
/// `Refused` when it is truncated or of a type this codec does not know.
pub fn decode(b : BytesView) -> (Frame, Int32) raise Refused {
  match decode_opt(b) {
    Some(frame) => frame
    None => raise Malformed("truncated or unknown frame")
  }
}
