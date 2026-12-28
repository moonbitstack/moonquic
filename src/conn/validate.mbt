// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Frame admissibility checks (RFC 9000 §12.4, §13.1, §19).

///|
priv struct Fault {
  code : UInt64
  reason : Bytes
}

///|
let max_streams : UInt64 = 1UL << 60

///|
let max_ack_exponent : UInt64 = 20UL

///|
let max_ack_delay : UInt64 = 1UL << 14

///|
let min_udp_payload : UInt64 = 1200UL

///|
let max_cid : Int32 = 20

///|
priv struct Standing {
  server : Bool
  streams : @stream.Streams
  sched : @stream.Scheduler
  sent : Int64
}

///|
fn permitted(level : Level, frame : @frame.Frame) -> Bool {
  match level {
    Initial | Handshake =>
      frame
      is (Padding(_)
      | Ping
      | Crypto(..)
      | Ack(..)
      | AckEcn(..)
      | ConnectionClose(..))
    Application => true
  }
}

///|
fn permitted_zero_rtt(frame : @frame.Frame) -> Bool {
  !(frame
  is (Ack(..)
  | AckEcn(..)
  | Crypto(..)
  | NewToken(..)
  | RetireConnectionId(_)
  | HandshakeDone))
}

///|
fn frame_fault(
  level : Level,
  frame : @frame.Frame,
  standing : Standing,
) -> Fault? {
  guard permitted(level, frame) else {
    return Some({
      code: protocol_violation,
      reason: b"frame outside its level",
    })
  }
  match frame {
    Ack(largest~, first_range~, ranges~, ..)
    | AckEcn(largest~, first_range~, ranges~, ..) => {
      let _ = @frame.Seen::read(largest, first_range, ranges) catch {
        _ =>
          return Some({
            code: frame_encoding_error,
            reason: b"an acknowledgement range below packet 0",
          })
      }
      if largest.reinterpret_as_int64() >= standing.sent {
        return Some({
          code: protocol_violation,
          reason: b"acknowledged a packet never sent",
        })
      }
      None
    }
    PathAck(path_id~, largest~, first_range~, ranges~, ..)
    | PathAckEcn(path_id~, largest~, first_range~, ranges~, ..) => {
      let _ = path_id
      let _ = @frame.Seen::read(largest, first_range, ranges) catch {
        _ =>
          return Some({
            code: frame_encoding_error,
            reason: b"an acknowledgement range below packet 0",
          })
      }
      None
    }
    MaxStreams(bidi=_, max~) =>
      if max > max_streams {
        Some({
          code: frame_encoding_error,
          reason: b"MAX_STREAMS past the stream-number space",
        })
      } else {
        None
      }
    StreamsBlocked(bidi=_, max~) =>
      if max > max_streams {
        Some({
          code: stream_limit_error,
          reason: b"STREAMS_BLOCKED past the stream-number space",
        })
      } else {
        None
      }
    NewConnectionId(seq~, retire_prior_to~, conn_id~, reset_token~) =>
      if conn_id.length() == 0 {
        Some({
          code: frame_encoding_error,
          reason: b"NEW_CONNECTION_ID with no id",
        })
      } else if retire_prior_to > seq {
        Some({
          code: frame_encoding_error,
          reason: b"retire_prior_to past the sequence number",
        })
      } else if reset_token.length() != 16 {
        Some({
          code: frame_encoding_error,
          reason: b"NEW_CONNECTION_ID with a short reset token",
        })
      } else {
        None
      }
    PathNewConnectionId(
      path_id~,
      seq~,
      retire_prior_to~,
      conn_id~,
      reset_token~,
    ) =>
      if path_id > max_path_id {
        Some({ code: protocol_violation, reason: b"a path id past 2^32-1", })
      } else if conn_id.length() == 0 {
        Some({
          code: frame_encoding_error,
          reason: b"PATH_NEW_CONNECTION_ID with no id",
        })
      } else if retire_prior_to > seq {
        Some({
          code: frame_encoding_error,
          reason: b"retire_prior_to past the sequence number",
        })
      } else if reset_token.length() != 16 {
        Some({
          code: frame_encoding_error,
          reason: b"PATH_NEW_CONNECTION_ID with a short reset token",
        })
      } else {
        None
      }
    PathRetireConnectionId(path_id~, ..) =>
      if path_id > max_path_id {
        Some({ code: protocol_violation, reason: b"a path id past 2^32-1", })
      } else {
        None
      }
    PathCidsBlocked(path_id~, ..) =>
      if path_id > max_path_id {
        Some({ code: protocol_violation, reason: b"a path id past 2^32-1", })
      } else {
        None
      }
    PathAbandon(path_id~, ..) =>
      if path_id == 0UL {
        Some({ code: protocol_violation, reason: b"abandoned path 0", })
      } else {
        None
      }
    MaxPathId(max~) | PathsBlocked(max~) =>
      if max > max_path_id {
        Some({ code: protocol_violation, reason: b"a path id past 2^32-1", })
      } else {
        None
      }
    NewToken(_) | HandshakeDone =>
      if standing.server {
        Some({
          code: protocol_violation,
          reason: b"a frame only a server sends",
        })
      } else {
        None
      }
    Stream(id~, ..) =>
      if @stream.is_local(id, server=standing.server) &&
        (!@stream.is_bidi(id) || !standing.sched.opened(id)) {
        Some({ code: stream_state_error, reason: b"STREAM on a local stream", })
      } else {
        stream_limit(id, standing)
      }
    ResetStream(id~, ..) =>
      if @stream.is_local(id, server=standing.server) && !@stream.is_bidi(id) {
        Some({
          code: stream_state_error,
          reason: b"RESET_STREAM on a local stream",
        })
      } else {
        None
      }
    StopSending(id~, ..)
    | MaxStreamData(id~, ..)
    | StreamDataBlocked(id~, ..) =>
      if !@stream.is_writable(id, server=standing.server) {
        Some({
          code: stream_state_error,
          reason: b"a frame for a stream we cannot send on",
        })
      } else if !standing.sched.opened(id) && !standing.streams.contains(id) {
        Some({
          code: stream_state_error,
          reason: b"a frame for a stream that does not exist",
        })
      } else {
        None
      }
    _ => None
  }
}

///|
fn stream_limit(id : UInt64, standing : Standing) -> Fault? {
  if standing.streams.contains(id) {
    return None
  }
  let bidi = @stream.is_bidi(id)
  if @stream.sequence(id) + 1UL > standing.streams.limit(bidi~) {
    Some({
      code: stream_limit_error,
      reason: b"a stream past the limit this end advertised",
    })
  } else {
    None
  }
}

///|
fn frames_fault(
  level : Level,
  frames : Array[@frame.Frame],
  standing : Standing,
) -> Fault? {
  if frames.length() == 0 {
    return Some({
      code: protocol_violation,
      reason: b"a packet with no frames",
    })
  }
  for frame in frames {
    if frame_fault(level, frame, standing) is Some(fault) {
      return Some(fault)
    }
  }
  None
}

///|
fn path_ack_fault(
  frames : Array[@frame.Frame],
  sent_on : (UInt64) -> Int64,
) -> Fault? {
  for frame in frames {
    match frame {
      PathAck(path_id~, largest~, ..) | PathAckEcn(path_id~, largest~, ..) =>
        if largest.reinterpret_as_int64() >= sent_on(path_id) {
          return Some({
            code: protocol_violation,
            reason: b"acknowledged a packet never sent",
          })
        }
      _ => ()
    }
  }
  None
}

///|
fn zero_rtt_fault(frames : Array[@frame.Frame]) -> Fault? {
  if frames.length() == 0 {
    return Some({
      code: protocol_violation,
      reason: b"a packet with no frames",
    })
  }
  for frame in frames {
    if !permitted_zero_rtt(frame) {
      return Some({
        code: protocol_violation,
        reason: b"frame not allowed in 0-RTT",
      })
    }
  }
  None
}
