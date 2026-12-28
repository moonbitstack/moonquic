// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Strongly typed IETF QLOG events for QUIC telemetry.

///|
/// A structured QUIC trace event.
#derive(Eq, Debug)
pub(all) enum Event {
  PacketSent(pn~ : Int64, size~ : Int32, space~ : String, ack_eliciting~ : Bool)
  PacketReceived(
    pn~ : Int64,
    size~ : Int32,
    space~ : String,
    ack_eliciting~ : Bool,
  )
  PacketDropped(size~ : Int32, reason~ : String)
  MetricsUpdated(
    min_rtt~ : Int64,
    smoothed_rtt~ : Int64,
    cwnd~ : Int64,
    bytes_in_flight~ : Int64,
    pacing_rate~ : Int64,
  )
  LossTimer(event~ : String, space~ : String, deadline~ : Int64)
  PathUpdated(path_id~ : UInt64, state~ : String)
  KeyUpdated(generation~ : UInt64, trigger~ : String)
  MtuUpdated(mtu~ : Int32, phase~ : String)
}

///|
/// Serialize a QLOG event as a single-line JSON object with timestamp in microseconds.
pub fn Event::to_json_line(self : Event, now : Int64) -> String {
  match self {
    PacketSent(pn~, size~, space~, ack_eliciting~) =>
      "{\"time\":\{now},\"name\":\"quic:packet_sent\",\"data\":{\"pn\":\{pn},\"size\":\{size},\"space\":\"\{space}\",\"ack_eliciting\":\{ack_eliciting}}}"
    PacketReceived(pn~, size~, space~, ack_eliciting~) =>
      "{\"time\":\{now},\"name\":\"quic:packet_received\",\"data\":{\"pn\":\{pn},\"size\":\{size},\"space\":\"\{space}\",\"ack_eliciting\":\{ack_eliciting}}}"
    PacketDropped(size~, reason~) =>
      "{\"time\":\{now},\"name\":\"quic:packet_dropped\",\"data\":{\"size\":\{size},\"reason\":\"\{reason}\"}}"
    MetricsUpdated(
      min_rtt~,
      smoothed_rtt~,
      cwnd~,
      bytes_in_flight~,
      pacing_rate~,
    ) =>
      "{\"time\":\{now},\"name\":\"quic:metrics_updated\",\"data\":{\"min_rtt\":\{min_rtt},\"smoothed_rtt\":\{smoothed_rtt},\"cwnd\":\{cwnd},\"bytes_in_flight\":\{bytes_in_flight},\"pacing_rate\":\{pacing_rate}}}"
    LossTimer(event~, space~, deadline~) =>
      "{\"time\":\{now},\"name\":\"quic:loss_timer_updated\",\"data\":{\"event\":\"\{event}\",\"space\":\"\{space}\",\"deadline\":\{deadline}}}"
    PathUpdated(path_id~, state~) =>
      "{\"time\":\{now},\"name\":\"quic:path_updated\",\"data\":{\"path_id\":\{path_id},\"state\":\"\{state}\"}}"
    KeyUpdated(generation~, trigger~) =>
      "{\"time\":\{now},\"name\":\"quic:key_updated\",\"data\":{\"generation\":\{generation},\"trigger\":\"\{trigger}\"}}"
    MtuUpdated(mtu~, phase~) =>
      "{\"time\":\{now},\"name\":\"quic:mtu_updated\",\"data\":{\"mtu\":\{mtu},\"phase\":\"\{phase}\"}}"
  }
}

///|
pub extend Event with Debug::{to_repr}

///|
pub extend Event with Eq::{not_equal, equal}
