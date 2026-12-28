// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9002 loss-detection policy and round-trip estimator (§5, §6).

///|
/// The constants RFC 9002 leaves as tunables, and two connection parameters.
pub(all) struct Policy {
  packets : Int64
  time : Double
  granularity : Int64
  initial_rtt : Int64
  persistent : Int64
  reduction : Double
  datagram : Int64
  ack_delay : Int64
}

///|
/// RFC 9002's recommended constants.
pub let policy : Policy = {
  packets: 3,
  time: 9.0 / 8.0,
  granularity: 1_000,
  initial_rtt: 333_000,
  persistent: 3,
  reduction: 0.5,
  datagram: 1_200,
  ack_delay: 25_000,
}

///|
/// A policy by name, each part defaulting to RFC 9002's recommendation.
pub fn Policy::new(
  packets~ : Int64 = 3,
  time~ : Double = 9.0 / 8.0,
  granularity~ : Int64 = 1_000,
  initial_rtt~ : Int64 = 333_000,
  persistent~ : Int64 = 3,
  reduction~ : Double = 0.5,
  datagram~ : Int64 = 1_200,
  ack_delay~ : Int64 = 25_000,
) -> Policy {
  {
    packets,
    time,
    granularity,
    initial_rtt,
    persistent,
    reduction,
    datagram,
    ack_delay,
  }
}

///|
/// An endpoint's round-trip estimate for one packet-number space (RFC 9002 §5).
pub struct Rtt {
  mut latest : Int64
  mut min : Int64
  mut smoothed : Int64
  mut variation : Int64
  mut sampled : Bool
}

///|
pub fn Rtt::new() -> Rtt {
  { latest: 0, min: 0, smoothed: 0, variation: 0, sampled: false, }
}

///|
pub fn Rtt::reset(self : Rtt) -> Unit {
  self.latest = 0
  self.min = 0
  self.smoothed = 0
  self.variation = 0
  self.sampled = false
}

///|
/// Fold in a round-trip sample (RFC 9002 §5.3).
pub fn Rtt::sample(
  self : Rtt,
  latest : Int64,
  ack_delay~ : Int64,
  policy~ : Policy = policy,
) -> Unit {
  self.latest = latest
  if self.sampled {
    if latest < self.min {
      self.min = latest
    }
    let capped = if ack_delay < policy.ack_delay {
      ack_delay
    } else {
      policy.ack_delay
    }
    let adjusted = if latest >= self.min + capped {
      latest - capped
    } else {
      latest
    }
    let diff = self.smoothed - adjusted
    let spread = if diff < 0L { -diff } else { diff }
    self.variation = (3L * self.variation + spread) / 4L
    self.smoothed = (7L * self.smoothed + adjusted) / 8L
  } else {
    self.min = latest
    self.smoothed = latest
    self.variation = latest / 2L
    self.sampled = true
  }
}

///|
pub fn Rtt::latest(self : Rtt) -> Int64 {
  self.latest
}

///|
pub fn Rtt::min(self : Rtt) -> Int64 {
  self.min
}

///|
pub fn Rtt::smoothed(self : Rtt) -> Int64 {
  self.smoothed
}

///|
pub fn Rtt::variation(self : Rtt) -> Int64 {
  self.variation
}

///|
pub fn Rtt::sampled(self : Rtt) -> Bool {
  self.sampled
}

///|
/// The Probe Timeout (RFC 9002 §6.2.1–§6.2.2).
pub fn Rtt::pto(self : Rtt, policy~ : Policy = policy) -> Int64 {
  if !self.sampled {
    return 2L * policy.initial_rtt
  }
  let four = 4L * self.variation
  let spread = if four > policy.granularity { four } else { policy.granularity }
  self.smoothed + spread + policy.ack_delay
}

///|
/// The loss time threshold (RFC 9002 §6.1.2).
pub fn Rtt::threshold(self : Rtt, policy~ : Policy = policy) -> Int64 {
  let m = if self.smoothed > self.latest { self.smoothed } else { self.latest }
  let scaled = (m.to_double() * policy.time).to_int64()
  if scaled > policy.granularity {
    scaled
  } else {
    policy.granularity
  }
}
