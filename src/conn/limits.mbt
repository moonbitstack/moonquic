// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Transport-parameter Limits model and TLS extension wrappers (RFC 9000 §18.2, RFC 9001 §8.2).

///|
#derive(Eq, Debug)
pub(all) struct Limits {
  idle_timeout : UInt64
  udp_payload : UInt64
  data : UInt64
  stream_data_bidi_local : UInt64
  stream_data_bidi_remote : UInt64
  stream_data_uni : UInt64
  streams_bidi : UInt64
  streams_uni : UInt64
  ack_delay_exponent : UInt64
  max_ack_delay : UInt64
  active_connection_ids : UInt64
  migration : Bool
  datagram_frame : UInt64
}

///|
pub let limits : Limits = {
  idle_timeout: 0,
  udp_payload: 65527,
  data: 0,
  stream_data_bidi_local: 0,
  stream_data_bidi_remote: 0,
  stream_data_uni: 0,
  streams_bidi: 0,
  streams_uni: 0,
  ack_delay_exponent: 3,
  max_ack_delay: 25,
  active_connection_ids: 2,
  migration: true,
  datagram_frame: 0,
}

///|
pub fn Limits::new(
  idle_timeout~ : UInt64 = 0,
  udp_payload~ : UInt64 = 65527,
  data~ : UInt64 = 0,
  stream_data_bidi_local~ : UInt64 = 0,
  stream_data_bidi_remote~ : UInt64 = 0,
  stream_data_uni~ : UInt64 = 0,
  streams_bidi~ : UInt64 = 0,
  streams_uni~ : UInt64 = 0,
  ack_delay_exponent~ : UInt64 = 3,
  max_ack_delay~ : UInt64 = 25,
  active_connection_ids~ : UInt64 = 2,
  migration~ : Bool = true,
  datagram_frame~ : UInt64 = 0,
) -> Limits {
  {
    idle_timeout,
    udp_payload,
    data,
    stream_data_bidi_local,
    stream_data_bidi_remote,
    stream_data_uni,
    streams_bidi,
    streams_uni,
    ack_delay_exponent,
    max_ack_delay,
    active_connection_ids,
    migration,
    datagram_frame,
  }
}

///|
pub fn Limits::read(
  params : ArrayView[Param],
  base~ : Limits = limits,
) -> Limits {
  let mut out = base
  for p in params {
    let n = p.as_int()
    match (p.kind, n) {
      (MaxIdleTimeout, Some(v)) => out = { ..out, idle_timeout: v, }
      (MaxUdpPayload, Some(v)) => out = { ..out, udp_payload: v, }
      (MaxData, Some(v)) => out = { ..out, data: v, }
      (MaxStreamDataBidiLocal, Some(v)) =>
        out = { ..out, stream_data_bidi_local: v, }
      (MaxStreamDataBidiRemote, Some(v)) =>
        out = { ..out, stream_data_bidi_remote: v, }
      (MaxStreamDataUni, Some(v)) => out = { ..out, stream_data_uni: v, }
      (MaxStreamsBidi, Some(v)) => out = { ..out, streams_bidi: v, }
      (MaxStreamsUni, Some(v)) => out = { ..out, streams_uni: v, }
      (AckDelayExponent, Some(v)) => out = { ..out, ack_delay_exponent: v, }
      (MaxAckDelay, Some(v)) => out = { ..out, max_ack_delay: v, }
      (ActiveConnectionIdLimit, Some(v)) =>
        out = { ..out, active_connection_ids: v, }
      (MaxDatagramFrameSize, Some(v)) => out = { ..out, datagram_frame: v, }
      (DisableActiveMigration, _) => out = { ..out, migration: false, }
      _ => ()
    }
  }
  out
}

///|
pub fn Limits::params(self : Limits) -> Array[Param] {
  let out : Array[Param] = []
  let put = (kind : Kind, v : UInt64, base : UInt64) => {
    if v != base {
      out.push(Param::int(kind, v))
    }
  }
  put(MaxIdleTimeout, self.idle_timeout, limits.idle_timeout)
  put(MaxUdpPayload, self.udp_payload, limits.udp_payload)
  put(MaxData, self.data, limits.data)
  put(
    MaxStreamDataBidiLocal,
    self.stream_data_bidi_local,
    limits.stream_data_bidi_local,
  )
  put(
    MaxStreamDataBidiRemote,
    self.stream_data_bidi_remote,
    limits.stream_data_bidi_remote,
  )
  put(MaxStreamDataUni, self.stream_data_uni, limits.stream_data_uni)
  put(MaxStreamsBidi, self.streams_bidi, limits.streams_bidi)
  put(MaxStreamsUni, self.streams_uni, limits.streams_uni)
  put(AckDelayExponent, self.ack_delay_exponent, limits.ack_delay_exponent)
  put(MaxAckDelay, self.max_ack_delay, limits.max_ack_delay)
  put(
    ActiveConnectionIdLimit,
    self.active_connection_ids,
    limits.active_connection_ids,
  )
  put(MaxDatagramFrameSize, self.datagram_frame, limits.datagram_frame)
  if !self.migration {
    out.push(Param::flag(DisableActiveMigration))
  }
  out
}

///|
pub fn of_extensions(extensions : ArrayView[@ext.Ext]) -> Array[Param] {
  match @ext.find(extensions, QuicTransportParameters) {
    Some(e) =>
      match decode_opt(e.data[:]) {
        Some(params) => params
        None => []
      }
    None => []
  }
}

///|
pub fn extension(params : ArrayView[Param]) -> @ext.Ext {
  { kind: QuicTransportParameters, data: encode(params), }
}

///|
pub extend Limits with Debug::{to_repr}

///|
pub extend Limits with Eq::{not_equal, equal}
