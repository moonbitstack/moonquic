// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Three-layer configuration merging (Preset < Config < Flat) via @moonknob.

///|
/// Built-in QUIC tuning presets.
#derive(Eq, Debug)
pub(all) enum Preset {
  Interactive
  Bulk
  LowMemory
}

///|
/// Default `Config` for a named preset.
pub fn Config::preset(kind : Preset) -> Config {
  let base = Config::default()
  match kind {
    Interactive =>
      {
        ..base,
        idle_timeout: 15_000_000L,
        max_ack_delay: 10_000L,
        initial_max_data: 524_288UL,
        initial_max_stream_data: 262_144UL,
        max_datagram_frame_size: 1200UL,
      }
    Bulk =>
      {
        ..base,
        idle_timeout: 60_000_000L,
        max_ack_delay: 25_000L,
        initial_max_data: 16_777_216UL,
        initial_max_stream_data: 4_194_304UL,
        streams_bidi: 256UL,
      }
    LowMemory =>
      {
        ..base,
        idle_timeout: 10_000_000L,
        initial_max_data: 65_536UL,
        initial_max_stream_data: 16_384UL,
        streams_bidi: 16UL,
        streams_uni: 16UL,
        connection_ids: 2UL,
      }
  }
}

///|
/// Three-layer `Config` resolution: `Preset < Config < Flat` overrides.
#callsite(autofill(loc))
pub fn Config::resolve(
  preset? : Preset,
  config? : Config,
  idle_timeout? : Int64,
  max_datagram? : Int64,
  max_ack_delay? : Int64,
  initial_max_data? : UInt64,
  initial_max_stream_data? : UInt64,
  max_datagram_frame_size? : UInt64,
  retry? : Bool,
  max_path_id? : UInt64,
  wins~ : @moonknob.Wins = Extra,
  loc~ : SourceLoc,
) -> Config {
  let seed = match preset {
    Some(p) => Config::preset(p)
    None => Config::default()
  }
  let (resolved, _) = @moonknob.Chain::of(seed, origin=Preset)
    .layer(Record("config"), fn(cur, merge, _prov) {
      match config {
        Some(c) =>
          {
            versions: c.versions,
            idle_timeout: merge.pick(
              "idle_timeout",
              cur.idle_timeout,
              Some(c.idle_timeout),
            ),
            close_period: merge.pick(
              "close_period",
              cur.close_period,
              Some(c.close_period),
            ),
            max_datagram: merge.pick(
              "max_datagram",
              cur.max_datagram,
              Some(c.max_datagram),
            ),
            max_ack_delay: merge.pick(
              "max_ack_delay",
              cur.max_ack_delay,
              Some(c.max_ack_delay),
            ),
            granularity: merge.pick(
              "granularity",
              cur.granularity,
              Some(c.granularity),
            ),
            initial_max_data: merge.pick(
              "initial_max_data",
              cur.initial_max_data,
              Some(c.initial_max_data),
            ),
            initial_max_stream_data: merge.pick(
              "initial_max_stream_data",
              cur.initial_max_stream_data,
              Some(c.initial_max_stream_data),
            ),
            max_frame: merge.pick("max_frame", cur.max_frame, Some(c.max_frame)),
            streams_bidi: merge.pick(
              "streams_bidi",
              cur.streams_bidi,
              Some(c.streams_bidi),
            ),
            streams_uni: merge.pick(
              "streams_uni",
              cur.streams_uni,
              Some(c.streams_uni),
            ),
            max_datagram_frame_size: merge.pick(
              "max_datagram_frame_size",
              cur.max_datagram_frame_size,
              Some(c.max_datagram_frame_size),
            ),
            connection_ids: merge.pick(
              "connection_ids",
              cur.connection_ids,
              Some(c.connection_ids),
            ),
            zero_rtt_data: merge.pick(
              "zero_rtt_data",
              cur.zero_rtt_data,
              Some(c.zero_rtt_data),
            ),
            zero_rtt_stream_data: merge.pick(
              "zero_rtt_stream_data",
              cur.zero_rtt_stream_data,
              Some(c.zero_rtt_stream_data),
            ),
            retry: merge.pick("retry", cur.retry, Some(c.retry)),
            max_path_id: merge.pick(
              "max_path_id",
              cur.max_path_id,
              Some(c.max_path_id),
            ),
          }
        None => cur
      }
    })
    .layer(@moonknob.Origin::here_flat("override", loc~), fn(
      cur,
      merge,
      _prov,
    ) {
      {
        ..cur,
        idle_timeout: merge.pick("idle_timeout", cur.idle_timeout, idle_timeout),
        max_datagram: merge.pick("max_datagram", cur.max_datagram, max_datagram),
        max_ack_delay: merge.pick(
          "max_ack_delay",
          cur.max_ack_delay,
          max_ack_delay,
        ),
        initial_max_data: merge.pick(
          "initial_max_data",
          cur.initial_max_data,
          initial_max_data,
        ),
        initial_max_stream_data: merge.pick(
          "initial_max_stream_data",
          cur.initial_max_stream_data,
          initial_max_stream_data,
        ),
        max_datagram_frame_size: merge.pick(
          "max_datagram_frame_size",
          cur.max_datagram_frame_size,
          max_datagram_frame_size,
        ),
        retry: merge.pick("retry", cur.retry, retry),
        max_path_id: merge.pick("max_path_id", cur.max_path_id, max_path_id),
      }
    })
    .settle(wins~, site="moonquic.Config::resolve", loc~)
  resolved
}

///|
pub extend Preset with Debug::{to_repr}

///|
pub extend Preset with Eq::{not_equal, equal}
