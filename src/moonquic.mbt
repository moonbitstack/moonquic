// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
pub using @conn {
  type Client,
  type Config,
  type Endpoint,
  type Event,
  type GreasePolicy,
  type Limits,
  type MinRtt,
  type PathMetric,
  type Phase,
  type Preferred,
  type Preset,
  type Redundant,
  type RoundRobin,
  type Session,
  trait MultipathScheduler,
}

///|
pub using @recovery {
  type Bbr,
  type Cubic,
  type EcnState,
  type EcnTracker,
  type MtuPhase,
  type MtuSearcher,
  type NewReno,
  type Pacer,
  type Policy,
  type ProbePhase,
  type State,
  trait Control,
}

///|
pub using @qlog {type JsonSeqQlog, type NoopQlog, type RingQlog, trait QlogSink}

///|
/// Preset configuration tuned for low-latency interactive traffic.
pub fn interactive() -> Config {
  @conn.Config::preset(Interactive)
}

///|
/// Preset configuration tuned for high-throughput bulk transfers.
pub fn bulk() -> Config {
  @conn.Config::preset(Bulk)
}

///|
/// Preset configuration tuned for constrained memory budgets.
pub fn low_memory() -> Config {
  @conn.Config::preset(LowMemory)
}
