// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Open congestion-control contract and RFC 9002 §7 NewReno implementation.

///|
/// A congestion controller (RFC 9002 §7).
pub(open) trait Control {
  fn window(Self) -> Int64
  fn in_flight(Self) -> Int64
  fn on_sent(Self, Int64) -> Unit
  fn on_ack(Self, Int64) -> Unit
  fn on_lost(Self, Int64) -> Unit
  fn on_congestion(Self, at~ : Int64, now~ : Int64) -> Unit
  fn on_persistent(Self) -> Unit
  fn on_ack_at(Self, Int64, now~ : Int64) -> Unit = _
  fn on_rtt(Self, sample~ : Int64, now~ : Int64) -> Unit = _
  fn on_new_path(Self) -> Unit = _
  fn pacing_rate(Self) -> Double? = _
}

///|
impl Control with fn on_ack_at(self, size, now~) {
  ignore(now)
  self.on_ack(size)
}

///|
impl Control with fn on_rtt(_, sample~, now~) {
  ignore(sample)
  ignore(now)
}

///|
impl Control with fn on_new_path(_) {
  ()
}

///|
impl Control with fn pacing_rate(_) {
  None
}

///|
/// Whether `bytes` more fit in the window.
pub fn can_send(control : &Control, bytes : Int64) -> Bool {
  control.in_flight() + bytes <= control.window()
}

///|
/// NewReno, the controller RFC 9002 §7 specifies.
pub struct NewReno {
  mut window : Int64
  mut ssthresh : Int64
  mut in_flight : Int64
  mut recovery : Int64
  policy : Policy
}

///|
pub fn NewReno::new(policy~ : Policy = policy) -> NewReno {
  let two = 2L * policy.datagram
  let ten = 10L * policy.datagram
  let floor = if two > 14_720L { two } else { 14_720L }
  let initial = if ten < floor { ten } else { floor }
  { window: initial, ssthresh: 1L << 60, in_flight: 0, recovery: -1L, policy, }
}

///|
pub fn NewReno::minimum(self : NewReno) -> Int64 {
  2L * self.policy.datagram
}

///|
pub fn NewReno::ssthresh(self : NewReno) -> Int64 {
  self.ssthresh
}

///|
pub fn NewReno::recovering(self : NewReno, at : Int64) -> Bool {
  self.recovery >= 0L && at <= self.recovery
}

///|
pub extend NewReno with Control::{on_ack_at, on_new_path, on_rtt}

///|
pub impl Control for NewReno with fn window(self) {
  self.window
}

///|
pub impl Control for NewReno with fn in_flight(self) {
  self.in_flight
}

///|
pub impl Control for NewReno with fn on_sent(self, size) {
  self.in_flight = self.in_flight + size
}

///|
pub impl Control for NewReno with fn on_ack(self, size) {
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
  if self.window < self.ssthresh {
    self.window = self.window + size
  } else {
    self.window = self.window + self.policy.datagram * size / self.window
  }
}

///|
pub impl Control for NewReno with fn on_lost(self, size) {
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
}

///|
pub impl Control for NewReno with fn on_congestion(self, at~, now~) {
  if self.recovering(at) {
    return
  }
  self.recovery = now
  self.ssthresh = (self.window.to_double() * self.policy.reduction).to_int64()
  let floor = self.minimum()
  self.window = if self.ssthresh > floor { self.ssthresh } else { floor }
}

///|
pub impl Control for NewReno with fn on_persistent(self) {
  self.window = self.minimum()
  self.recovery = -1L
}

///|
pub impl Control for NewReno with fn on_new_path(self) {
  let fresh = NewReno::new(policy=self.policy)
  self.window = fresh.window
  self.ssthresh = fresh.ssthresh
  self.recovery = fresh.recovery
}

///|
pub extend NewReno with Control::{
  window,
  in_flight,
  on_sent,
  on_ack,
  on_lost,
  on_congestion,
  on_persistent,
  pacing_rate,
}
