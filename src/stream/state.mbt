// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Stream error classification, identifiers (RFC 9000 §2.1), and state machines (§3.1–§3.2).

///|
/// Why a stream operation was refused.
#derive(Eq)
pub(all) suberror Refused {
  Illegal(String)
  Exceeded(limit~ : UInt64, got~ : UInt64)
  Conflict(String)
}

///|
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Illegal(m) => logger.write_string("Illegal(" + m + ")")
    Exceeded(limit~, got~) =>
      logger.write_string("Exceeded(limit=\{limit}, got=\{got})")
    Conflict(m) => logger.write_string("Conflict(" + m + ")")
  }
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(self) {
  match self {
    Exceeded(..) => @moonward.ErrorClass::Exceeded
    Illegal(_) | Conflict(_) => @moonward.ErrorClass::Refused
  }
}

///|
pub extend Refused with Show::{to_string, output}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
#derive(Eq, Debug)
pub(all) enum Initiator {
  Client
  Server
}

///|
#derive(Eq, Debug)
pub(all) enum Direction {
  Bidi
  Uni
}

///|
pub fn initiator(id : UInt64) -> Initiator {
  if (id & 1) == 0 {
    Client
  } else {
    Server
  }
}

///|
pub fn direction(id : UInt64) -> Direction {
  if (id & 2) == 0 {
    Bidi
  } else {
    Uni
  }
}

///|
pub fn is_bidi(id : UInt64) -> Bool {
  (id & 2) == 0
}

///|
pub fn is_client(id : UInt64) -> Bool {
  (id & 1) == 0
}

///|
pub fn sequence(id : UInt64) -> UInt64 {
  id >> 2
}

///|
pub fn id_of(
  initiator : Initiator,
  direction : Direction,
  seq : UInt64,
) -> UInt64 {
  let who = match initiator {
    Client => 0UL
    Server => 1UL
  }
  let way = match direction {
    Bidi => 0UL
    Uni => 2UL
  }
  (seq << 2) | way | who
}

///|
pub fn is_local(id : UInt64, server~ : Bool) -> Bool {
  match initiator(id) {
    Client => !server
    Server => server
  }
}

///|
pub fn is_writable(id : UInt64, server~ : Bool) -> Bool {
  is_local(id, server~) || is_bidi(id)
}

///|
#derive(Eq, Debug)
pub(all) enum Sending {
  Ready
  Send
  DataSent
  DataRecvd
  ResetSent
  ResetRecvd
}

///|
#derive(Eq, Debug)
pub(all) enum SendEvent {
  Write(fin~ : Bool)
  AllAcked
  ResetStream
  ResetAcked
}

///|
pub fn Sending::next(
  self : Sending,
  event : SendEvent,
) -> Sending raise Refused {
  match (self, event) {
    (Ready, Write(fin~)) | (Send, Write(fin~)) =>
      if fin {
        DataSent
      } else {
        Send
      }
    (DataSent, AllAcked) => DataRecvd
    (Ready, ResetStream) | (Send, ResetStream) | (DataSent, ResetStream) =>
      ResetSent
    (ResetSent, ResetAcked) => ResetRecvd
    _ => raise Illegal("a sending stream cannot take that step")
  }
}

///|
#derive(Eq, Debug)
pub(all) enum Receiving {
  Recv
  SizeKnown
  DataReceived
  DataRead
  ResetReceived
  ResetRead
}

///|
#derive(Eq, Debug)
pub(all) enum RecvEvent {
  Receive(fin~ : Bool)
  AllReceived
  AppRead
  ReceiveReset
  AppReadReset
}

///|
pub fn Receiving::next(
  self : Receiving,
  event : RecvEvent,
) -> Receiving raise Refused {
  match (self, event) {
    (Recv, Receive(fin~)) => if fin { SizeKnown } else { Recv }
    (SizeKnown, AllReceived) => DataReceived
    (DataReceived, AppRead) => DataRead
    (Recv, ReceiveReset)
    | (SizeKnown, ReceiveReset)
    | (DataReceived, ReceiveReset) => ResetReceived
    (ResetReceived, AppReadReset) => ResetRead
    _ => raise Illegal("a receiving stream cannot take that step")
  }
}

///|
pub extend Initiator with Debug::{to_repr}

///|
pub extend Initiator with Eq::{not_equal, equal}

///|
pub extend Direction with Debug::{to_repr}

///|
pub extend Direction with Eq::{not_equal, equal}

///|
pub extend Sending with Debug::{to_repr}

///|
pub extend Sending with Eq::{not_equal, equal}

///|
pub extend SendEvent with Debug::{to_repr}

///|
pub extend SendEvent with Eq::{not_equal, equal}

///|
pub extend Receiving with Debug::{to_repr}

///|
pub extend Receiving with Eq::{not_equal, equal}

///|
pub extend RecvEvent with Debug::{to_repr}

///|
pub extend RecvEvent with Eq::{not_equal, equal}
