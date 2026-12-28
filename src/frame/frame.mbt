// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC frames (RFC 9000 §19) — the content carried inside a packet's payload. Each
// frame starts with a varint type; its fields are varints too, except the fixed-width
// connection-ID tokens and path-validation data. This covers the full §19 frame set,
// RFC 9221 datagrams, draft-ietf-quic-multipath path frames, and
// draft-ietf-quic-ack-frequency (ACK_FREQUENCY / IMMEDIATE_ACK).

///|
/// A decoded QUIC frame. `Padding` collapses a run of zero bytes to its length;
/// `Stream` carries application data on a stream, with a byte `offset` and a `fin`
/// flag marking the end of the stream (RFC 9000 §19.8).
#derive(Eq, Debug)
pub(all) enum Frame {
  Padding(Int32)
  Ping
  Crypto(offset~ : UInt64, data~ : Bytes)
  Stream(id~ : UInt64, offset~ : UInt64, fin~ : Bool, data~ : Bytes)
  /// RFC 9221: an unreliable application datagram, carried whole and never retransmitted.
  Datagram(data~ : Bytes)
  Ack(
    largest~ : UInt64,
    delay~ : UInt64,
    first_range~ : UInt64,
    ranges~ : Array[(UInt64, UInt64)],
  )
  // ACK_ECN (0x03) repeats the ACK body, then the ECT(0), ECT(1) and CE counts the peer
  // has seen on this path (RFC 9000 §19.3.2).
  AckEcn(
    largest~ : UInt64,
    delay~ : UInt64,
    first_range~ : UInt64,
    ranges~ : Array[(UInt64, UInt64)],
    ect0~ : UInt64,
    ect1~ : UInt64,
    ce~ : UInt64,
  )
  ResetStream(id~ : UInt64, error_code~ : UInt64, final_size~ : UInt64)
  StopSending(id~ : UInt64, error_code~ : UInt64)
  NewToken(token~ : Bytes)
  MaxData(UInt64)
  MaxStreamData(id~ : UInt64, max~ : UInt64)
  // `bidi` selects the 0x12/0x16 (bidirectional) vs 0x13/0x17 (unidirectional) type.
  MaxStreams(bidi~ : Bool, max~ : UInt64)
  DataBlocked(UInt64)
  StreamDataBlocked(id~ : UInt64, max~ : UInt64)
  StreamsBlocked(bidi~ : Bool, max~ : UInt64)
  NewConnectionId(
    seq~ : UInt64,
    retire_prior_to~ : UInt64,
    conn_id~ : Bytes,
    reset_token~ : Bytes,
  )
  RetireConnectionId(UInt64)
  PathChallenge(Bytes)
  PathResponse(Bytes)
  HandshakeDone
  /// draft-ietf-quic-ack-frequency: asks the peer to acknowledge without delay.
  ImmediateAck
  /// draft-ietf-quic-ack-frequency: tunes the peer's acknowledgement cadence.
  AckFrequency(
    seq~ : UInt64,
    tolerance~ : UInt64,
    max_delay~ : UInt64,
    reordering~ : UInt64,
  )
  // `frame_type` is `Some` for a transport-error close (0x1c) and `None` for an
  // application-error close (0x1d), which omits the triggering frame type.
  ConnectionClose(error_code~ : UInt64, frame_type~ : UInt64?, reason~ : Bytes)
  // Multipath (draft-ietf-quic-multipath §4): a connection's paths beyond the one it started
  // on. Path 0 is the handshake's, and it is never given up. Each path numbers its packets
  // on its own, so an acknowledgement names the path it is about (§4.1).
  PathAck(
    path_id~ : UInt64,
    largest~ : UInt64,
    delay~ : UInt64,
    first_range~ : UInt64,
    ranges~ : Array[(UInt64, UInt64)],
  )
  // PATH_ACK of the ECN form (type 0x3f): the ACK body, then the three counts (§4.1).
  PathAckEcn(
    path_id~ : UInt64,
    largest~ : UInt64,
    delay~ : UInt64,
    first_range~ : UInt64,
    ranges~ : Array[(UInt64, UInt64)],
    ect0~ : UInt64,
    ect1~ : UInt64,
    ce~ : UInt64,
  )
  PathAbandon(path_id~ : UInt64, error_code~ : UInt64)
  // `available` picks PATH_STATUS_AVAILABLE (0x3e77) over PATH_STATUS_BACKUP (0x3e76); the
  // two share one sequence-number space per path (§4.3).
  PathStatus(path_id~ : UInt64, seq~ : UInt64, available~ : Bool)
  PathNewConnectionId(
    path_id~ : UInt64,
    seq~ : UInt64,
    retire_prior_to~ : UInt64,
    conn_id~ : Bytes,
    reset_token~ : Bytes,
  )
  PathRetireConnectionId(path_id~ : UInt64, seq~ : UInt64)
  MaxPathId(max~ : UInt64)
  PathsBlocked(max~ : UInt64)
  PathCidsBlocked(path_id~ : UInt64, next~ : UInt64)
}

///|
/// Whether a single frame is ack-eliciting (RFC 9000 §13.2.1): every frame except
/// PADDING, ACK, ACK_ECN, and CONNECTION_CLOSE obliges the peer to acknowledge the packet.
pub fn elicits_ack(frame : Frame) -> Bool {
  match frame {
    Padding(_)
    | Ack(..)
    | AckEcn(..)
    | PathAck(..)
    | PathAckEcn(..)
    | ConnectionClose(..) => false
    _ => true
  }
}

///|
/// Whether a frame type is a GREASE reserved frame (RFC 9000 §18.1 / `31 * N + 27`).
pub fn is_grease_type(ty : UInt64) -> Bool {
  ty >= 27UL && (ty - 27UL) % 31UL == 0UL
}

///|
pub extend Frame with Debug::{to_repr}

///|
pub extend Frame with Eq::{not_equal, equal}
