// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9000 §13.4 & Appendix A.4 end-to-end ECN validation tracker.

///|
/// ECN validation state for a path (RFC 9000 §13.4.2).
#derive(Eq, Debug)
pub(all) enum EcnState {
  Testing
  Capable
  Failed
}

///|
/// Tracks outbound ECT(0) packets and validates inbound ACK_ECN counters.
pub struct EcnTracker {
  mut state : EcnState
  mut sent_ect0 : UInt64
  mut acked_ect0 : UInt64
  mut acked_ect1 : UInt64
  mut acked_ce : UInt64
  mut validated_packets : Int32
  validation_threshold : Int32
}

///|
pub fn EcnTracker::new(validation_threshold~ : Int32 = 10) -> EcnTracker {
  {
    state: Testing,
    sent_ect0: 0UL,
    acked_ect0: 0UL,
    acked_ect1: 0UL,
    acked_ce: 0UL,
    validated_packets: 0,
    validation_threshold: if validation_threshold > 0 {
      validation_threshold
    } else {
      1
    },
  }
}

///|
pub fn EcnTracker::state(self : EcnTracker) -> EcnState {
  self.state
}

///|
/// Whether outbound packets should be marked ECT(0).
pub fn EcnTracker::should_mark(self : EcnTracker) -> Bool {
  self.state != Failed
}

///|
/// Record an outbound packet marked with ECT(0).
pub fn EcnTracker::on_sent_ect0(self : EcnTracker) -> Unit {
  if self.state != Failed {
    self.sent_ect0 = self.sent_ect0 + 1UL
  }
}

///|
/// Validate inbound ACK_ECN counters. Returns `true` if a genuine new CE signal arrived.
pub fn EcnTracker::on_ack(
  self : EcnTracker,
  ect0~ : UInt64,
  ect1~ : UInt64,
  ce~ : UInt64,
  newly_acked~ : Bool,
) -> Bool {
  if self.state == Failed {
    return false
  }
  // RFC 9000 §13.4.2.1: counters must never decrease.
  if ect0 < self.acked_ect0 || ect1 < self.acked_ect1 || ce < self.acked_ce {
    self.state = Failed
    return false
  }
  let delta_ect0 = ect0 - self.acked_ect0
  let delta_ect1 = ect1 - self.acked_ect1
  let delta_ce = ce - self.acked_ce
  let total_sum = ect0 + ect1 + ce
  // Bleaching/zeroing detection: if we sent ECT(0) and got a newly acked ACK_ECN with no increase.
  if newly_acked &&
    self.sent_ect0 > 0UL &&
    delta_ect0 == 0UL &&
    delta_ect1 == 0UL &&
    delta_ce == 0UL {
    self.state = Failed
    return false
  }
  // Peer reports more ECN-marked packets than we ever sent.
  if total_sum > self.sent_ect0 && self.sent_ect0 > 0UL {
    self.state = Failed
    return false
  }
  self.acked_ect0 = ect0
  self.acked_ect1 = ect1
  self.acked_ce = ce
  if newly_acked && (delta_ect0 > 0UL || delta_ce > 0UL) {
    self.validated_packets = self.validated_packets + 1
    if self.state == Testing &&
      self.validated_packets >= self.validation_threshold {
      self.state = Capable
    }
  }
  delta_ce > 0UL
}

///|
pub fn EcnTracker::ce_count(self : EcnTracker) -> UInt64 {
  self.acked_ce
}

///|
pub fn EcnTracker::reset(self : EcnTracker) -> Unit {
  self.state = Testing
  self.sent_ect0 = 0UL
  self.acked_ect0 = 0UL
  self.acked_ect1 = 0UL
  self.acked_ce = 0UL
  self.validated_packets = 0
}

///|
pub extend EcnState with Debug::{to_repr}

///|
pub extend EcnState with Eq::{not_equal, equal}
