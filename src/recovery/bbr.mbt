// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BBRv3 (draft-cardwell-iccrg-bbr): dual-envelope bandwidth and inflight bounds
// (`bw_lo`/`bw_hi`, `inflight_lo`/`inflight_hi`), four-phase ProbeBW cycle
// (`Down`/`Cruise`/`Refill`/`Up`), and explicit loss-rate (> 2%) / ECN CE reaction.

///|
/// Where a BBR sender is in its bandwidth-probing cycle.
#derive(Eq, Debug)
pub(all) enum Mode {
  Startup
  Drain
  ProbeBw
  ProbeRtt
}

///|
/// BBRv3 ProbeBW sub-phase (draft-cardwell-iccrg-bbr §4.3.3).
#derive(Eq, Debug)
pub(all) enum ProbePhase {
  Down
  Cruise
  Refill
  Up
}

///|
let startup_gain : Double = 2.885

///|
let bbr_beta : Double = 0.7

///|
let loss_thresh : Double = 0.02

///|
let probe_rtt_period : Int64 = 200_000L

///|
let probe_rtt_datagrams : Int64 = 4L

///|
fn cwnd_gain(mode : Mode) -> Double {
  match mode {
    Startup => startup_gain
    Drain => 1.0
    ProbeBw => 2.0
    ProbeRtt => 1.0
  }
}

///|
/// A BBRv3 congestion controller implementing `Control`.
pub struct Bbr {
  mut window : Int64
  mut in_flight : Int64
  mut btl_bw : Double
  mut bw_hi : Double
  mut bw_lo : Double
  mut inflight_hi : Int64
  mut inflight_lo : Int64
  mut min_rtt : Int64
  mut min_rtt_at : Int64
  mut mode : Mode
  mut phase : ProbePhase
  mut delivered : Int64
  mut sample_at : Int64
  mut sample_delivered : Int64
  mut round_delivered : Int64
  mut round_lost : Int64
  mut full_bw : Double
  mut full_bw_count : Int32
  mut cycle : Int32
  mut cycle_at : Int64
  mut probe_rtt_at : Int64
  mut probe_rtt_done : Bool
  policy : Policy
}

///|
pub fn Bbr::new(policy~ : Policy = policy) -> Bbr {
  let two = 2L * policy.datagram
  let ten = 10L * policy.datagram
  let floor = if two > 14_720L { two } else { 14_720L }
  let initial = if ten < floor { ten } else { floor }
  {
    window: initial,
    in_flight: 0,
    btl_bw: 0.0,
    bw_hi: 0.0,
    bw_lo: 0.0,
    inflight_hi: 1L << 60,
    inflight_lo: 1L << 60,
    min_rtt: policy.initial_rtt,
    min_rtt_at: -1,
    mode: Startup,
    phase: Cruise,
    delivered: 0,
    sample_at: -1,
    sample_delivered: 0,
    round_delivered: 0,
    round_lost: 0,
    full_bw: 0.0,
    full_bw_count: 0,
    cycle: 0,
    cycle_at: 0,
    probe_rtt_at: 0,
    probe_rtt_done: false,
    policy,
  }
}

///|
pub fn Bbr::minimum(self : Bbr) -> Int64 {
  2L * self.policy.datagram
}

///|
pub fn Bbr::mode(self : Bbr) -> Mode {
  self.mode
}

///|
pub fn Bbr::probe_phase(self : Bbr) -> ProbePhase {
  self.phase
}

///|
pub fn Bbr::bandwidth(self : Bbr) -> Double {
  if self.bw_lo > 0.0 && self.bw_lo < self.btl_bw {
    self.bw_lo
  } else {
    self.btl_bw
  }
}

///|
pub fn Bbr::bw_hi(self : Bbr) -> Double {
  self.bw_hi
}

///|
pub fn Bbr::bw_lo(self : Bbr) -> Double {
  self.bw_lo
}

///|
pub fn Bbr::inflight_hi(self : Bbr) -> Int64 {
  self.inflight_hi
}

///|
pub fn Bbr::inflight_lo(self : Bbr) -> Int64 {
  self.inflight_lo
}

///|
pub fn Bbr::min_rtt(self : Bbr) -> Int64 {
  self.min_rtt
}

///|
fn Bbr::gain(self : Bbr) -> Double {
  match self.mode {
    Startup => startup_gain
    Drain => 1.0 / startup_gain
    ProbeBw =>
      match self.phase {
        Down => 0.9
        Cruise => 1.0
        Refill => 1.0
        Up => 1.25
      }
    ProbeRtt => 1.0
  }
}

///|
pub fn Bbr::bdp(self : Bbr) -> Int64 {
  (self.bandwidth() * self.min_rtt.to_double()).to_int64()
}

///|
pub fn Bbr::target(self : Bbr) -> Int64 {
  if self.mode == Startup && self.btl_bw == 0.0 {
    return self.window
  }
  let floor = self.minimum()
  if self.mode == ProbeRtt {
    let window = probe_rtt_datagrams * self.policy.datagram
    return if window > floor { window } else { floor }
  }
  let scaled = (self.bdp().to_double() * cwnd_gain(self.mode)).to_int64()
  let mut want = scaled + 3L * self.policy.datagram
  if self.inflight_hi < want {
    want = self.inflight_hi
  }
  if self.inflight_lo < want {
    want = self.inflight_lo
  }
  if want > floor {
    want
  } else {
    floor
  }
}

///|
/// Apply explicit congestion (ECN CE or >2% loss) to BBRv3 lower bounds.
pub fn Bbr::on_ecn_ce(self : Bbr) -> Unit {
  if self.btl_bw > 0.0 {
    let cap = self.bandwidth() * bbr_beta
    self.bw_lo = if self.bw_lo <= 0.0 || cap < self.bw_lo {
      cap
    } else {
      self.bw_lo
    }
  }
  let base = if self.in_flight > self.minimum() {
    self.in_flight
  } else {
    self.window
  }
  let target = (base.to_double() * bbr_beta).to_int64()
  let floor = self.minimum()
  self.inflight_lo = if target > floor { target } else { floor }
  if self.mode == Startup && self.btl_bw > 0.0 {
    self.mode = Drain
  }
  self.window = self.target()
}

///|
pub extend Bbr with Control::{on_new_path}

///|
pub impl Control for Bbr with fn window(self) {
  self.window
}

///|
pub impl Control for Bbr with fn in_flight(self) {
  self.in_flight
}

///|
pub impl Control for Bbr with fn on_sent(self, size) {
  self.in_flight = self.in_flight + size
}

///|
pub impl Control for Bbr with fn on_ack(self, size) {
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
}

///|
pub impl Control for Bbr with fn on_lost(self, size) {
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
  self.round_lost = self.round_lost + size
}

///|
pub impl Control for Bbr with fn on_congestion(self, at~, now~) {
  ignore(at)
  ignore(now)
  if self.btl_bw <= 0.0 {
    return
  }
  if self.mode == Startup {
    self.mode = Drain
  }
  let total = self.round_delivered + self.round_lost
  if total > 0L && self.round_lost.to_double() / total.to_double() > loss_thresh {
    self.on_ecn_ce()
    if self.mode == ProbeBw && self.phase == Up {
      self.inflight_hi = if self.in_flight > self.minimum() {
        self.in_flight
      } else {
        self.window
      }
      self.phase = Down
    }
  }
}

///|
pub impl Control for Bbr with fn on_persistent(self) {
  self.window = self.minimum()
  self.btl_bw = 0.0
  self.bw_hi = 0.0
  self.bw_lo = 0.0
  self.inflight_hi = 1L << 60
  self.inflight_lo = 1L << 60
  self.mode = ProbeRtt
  self.sample_at = -1L
  self.probe_rtt_at = 0L
  self.probe_rtt_done = false
}
