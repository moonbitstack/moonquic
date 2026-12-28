// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
/// Read one frame at the start of `b`, returning it and the bytes it occupied, or `None` on a
/// truncated frame or a type this codec does not know.
fn decode_opt(b : BytesView) -> (Frame, Int32)? {
  guard @quic.decode(b) is Some((ftype, tlen)) else { return None }
  match ftype {
    0UL => {
      let mut n = 0
      while n < b.length() && b[n].to_int() == 0 {
        n = n + 1
      }
      Some((Padding(n), n))
    }
    1UL => Some((Ping, tlen))
    2UL => {
      guard read_ack(b, tlen)
        is Some((largest, delay, first_range, ranges, off)) else {
        return None
      }
      Some((Ack(largest~, delay~, first_range~, ranges~), off))
    }
    3UL => {
      guard read_ack(b, tlen)
        is Some((largest, delay, first_range, ranges, body_end)) else {
        return None
      }
      let mut off = body_end
      guard @quic.decode(b[off:]) is Some((ect0, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((ect1, l2)) else { return None }
      off = off + l2
      guard @quic.decode(b[off:]) is Some((ce, l3)) else { return None }
      off = off + l3
      Some(
        (
          AckEcn(largest~, delay~, first_range~, ranges~, ect0~, ect1~, ce~),
          off,
        ),
      )
    }
    6UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((offset, olen)) else { return None }
      off = off + olen
      guard @quic.decode(b[off:]) is Some((length, llen)) else { return None }
      off = off + llen
      let dlen = length.to_int()
      if b.length() < off + dlen {
        return None
      }
      let data = b[off:off + dlen].to_owned()
      off = off + dlen
      Some((Crypto(offset~, data~), off))
    }
    ty if ty >= 8UL && ty <= 15UL => {
      let ti = ty.to_int()
      let has_off = (ti & 0x04) != 0
      let has_len = (ti & 0x02) != 0
      let fin = (ti & 0x01) != 0
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((id, ilen)) else { return None }
      off = off + ilen
      let mut offset = 0UL
      if has_off {
        guard @quic.decode(b[off:]) is Some((o, olen)) else { return None }
        offset = o
        off = off + olen
      }
      let data = if has_len {
        guard @quic.decode(b[off:]) is Some((length, llen)) else { return None }
        off = off + llen
        let dlen = length.to_int()
        if b.length() < off + dlen {
          return None
        }
        let d = b[off:off + dlen].to_owned()
        off = off + dlen
        d
      } else {
        let d = b[off:].to_owned()
        off = b.length()
        d
      }
      Some((Stream(id~, offset~, fin~, data~), off))
    }
    4UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((error_code, l2)) else { return None }
      off = off + l2
      guard @quic.decode(b[off:]) is Some((final_size, l3)) else { return None }
      off = off + l3
      Some((ResetStream(id~, error_code~, final_size~), off))
    }
    5UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((error_code, l2)) else { return None }
      off = off + l2
      Some((StopSending(id~, error_code~), off))
    }
    7UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((length, ll)) else { return None }
      off = off + ll
      let n = length.to_int()
      if b.length() < off + n {
        return None
      }
      let token = b[off:off + n].to_owned()
      off = off + n
      Some((NewToken(token~), off))
    }
    0x10UL => {
      guard @quic.decode(b[tlen:]) is Some((v, vl)) else { return None }
      Some((MaxData(v), tlen + vl))
    }
    0x11UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((max, l2)) else { return None }
      off = off + l2
      Some((MaxStreamData(id~, max~), off))
    }
    ty if ty == 0x12UL || ty == 0x13UL => {
      guard @quic.decode(b[tlen:]) is Some((max, vl)) else { return None }
      Some((MaxStreams(bidi=ty == 0x12UL, max~), tlen + vl))
    }
    0x14UL => {
      guard @quic.decode(b[tlen:]) is Some((v, vl)) else { return None }
      Some((DataBlocked(v), tlen + vl))
    }
    0x15UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((max, l2)) else { return None }
      off = off + l2
      Some((StreamDataBlocked(id~, max~), off))
    }
    ty if ty == 0x16UL || ty == 0x17UL => {
      guard @quic.decode(b[tlen:]) is Some((max, vl)) else { return None }
      Some((StreamsBlocked(bidi=ty == 0x16UL, max~), tlen + vl))
    }
    0x18UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((seq, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((retire_prior_to, l2)) else {
        return None
      }
      off = off + l2
      if b.length() < off + 1 {
        return None
      }
      let cid_len = b[off].to_int()
      off = off + 1
      if b.length() < off + cid_len + 16 {
        return None
      }
      let conn_id = b[off:off + cid_len].to_owned()
      off = off + cid_len
      let reset_token = b[off:off + 16].to_owned()
      off = off + 16
      Some(
        (NewConnectionId(seq~, retire_prior_to~, conn_id~, reset_token~), off),
      )
    }
    0x19UL => {
      guard @quic.decode(b[tlen:]) is Some((seq, vl)) else { return None }
      Some((RetireConnectionId(seq), tlen + vl))
    }
    0x1aUL => {
      if b.length() < tlen + 8 {
        return None
      }
      Some((PathChallenge(b[tlen:tlen + 8].to_owned()), tlen + 8))
    }
    0x1bUL => {
      if b.length() < tlen + 8 {
        return None
      }
      Some((PathResponse(b[tlen:tlen + 8].to_owned()), tlen + 8))
    }
    0x1eUL => Some((HandshakeDone, tlen))
    0x1fUL => Some((ImmediateAck, tlen))
    0xafUL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((seq, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((tolerance, l2)) else { return None }
      off = off + l2
      guard @quic.decode(b[off:]) is Some((max_delay, l3)) else { return None }
      off = off + l3
      guard @quic.decode(b[off:]) is Some((reordering, l4)) else { return None }
      off = off + l4
      Some((AckFrequency(seq~, tolerance~, max_delay~, reordering~), off))
    }
    0x1cUL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((error_code, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((ft, l2)) else { return None }
      off = off + l2
      guard @quic.decode(b[off:]) is Some((rlen, l3)) else { return None }
      off = off + l3
      let n = rlen.to_int()
      if b.length() < off + n {
        return None
      }
      let reason = b[off:off + n].to_owned()
      off = off + n
      Some((ConnectionClose(error_code~, frame_type=Some(ft), reason~), off))
    }
    0x1dUL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((error_code, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((rlen, l2)) else { return None }
      off = off + l2
      let n = rlen.to_int()
      if b.length() < off + n {
        return None
      }
      let reason = b[off:off + n].to_owned()
      off = off + n
      Some((ConnectionClose(error_code~, frame_type=None, reason~), off))
    }
    ty if ty == 0x3eUL || ty == 0x3fUL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((path_id, l0)) else { return None }
      off = off + l0
      guard read_ack(b, off)
        is Some((largest, delay, first_range, ranges, after)) else {
        return None
      }
      off = after
      if ty == 0x3eUL {
        Some((PathAck(path_id~, largest~, delay~, first_range~, ranges~), off))
      } else {
        guard @quic.decode(b[off:]) is Some((ect0, l7)) else { return None }
        off = off + l7
        guard @quic.decode(b[off:]) is Some((ect1, l8)) else { return None }
        off = off + l8
        guard @quic.decode(b[off:]) is Some((ce, l9)) else { return None }
        off = off + l9
        Some(
          (
            PathAckEcn(
              path_id~,
              largest~,
              delay~,
              first_range~,
              ranges~,
              ect0~,
              ect1~,
              ce~,
            ),
            off,
          ),
        )
      }
    }
    0x3e75UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((path_id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((error_code, l2)) else { return None }
      off = off + l2
      Some((PathAbandon(path_id~, error_code~), off))
    }
    ty if ty == 0x3e76UL || ty == 0x3e77UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((path_id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((seq, l2)) else { return None }
      off = off + l2
      Some((PathStatus(path_id~, seq~, available=ty == 0x3e77UL), off))
    }
    0x3e78UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((path_id, l0)) else { return None }
      off = off + l0
      guard @quic.decode(b[off:]) is Some((seq, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((retire_prior_to, l2)) else {
        return None
      }
      off = off + l2
      if b.length() < off + 1 {
        return None
      }
      let cid_len = b[off].to_int()
      off = off + 1
      if b.length() < off + cid_len + 16 {
        return None
      }
      let conn_id = b[off:off + cid_len].to_owned()
      off = off + cid_len
      let reset_token = b[off:off + 16].to_owned()
      off = off + 16
      Some(
        (
          PathNewConnectionId(
            path_id~,
            seq~,
            retire_prior_to~,
            conn_id~,
            reset_token~,
          ),
          off,
        ),
      )
    }
    0x3e79UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((path_id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((seq, l2)) else { return None }
      off = off + l2
      Some((PathRetireConnectionId(path_id~, seq~), off))
    }
    0x3e7aUL => {
      guard @quic.decode(b[tlen:]) is Some((max, vl)) else { return None }
      Some((MaxPathId(max~), tlen + vl))
    }
    0x3e7bUL => {
      guard @quic.decode(b[tlen:]) is Some((max, vl)) else { return None }
      Some((PathsBlocked(max~), tlen + vl))
    }
    0x3e7cUL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((path_id, l1)) else { return None }
      off = off + l1
      guard @quic.decode(b[off:]) is Some((next, l2)) else { return None }
      off = off + l2
      Some((PathCidsBlocked(path_id~, next~), off))
    }
    0x30UL => Some((Datagram(data=b[tlen:].to_owned()), b.length()))
    0x31UL => {
      let mut off = tlen
      guard @quic.decode(b[off:]) is Some((length, llen)) else { return None }
      off = off + llen
      let n = length.to_int()
      if b.length() < off + n {
        return None
      }
      let data = b[off:off + n].to_owned()
      off = off + n
      Some((Datagram(data~), off))
    }
    _ => None
  }
}
