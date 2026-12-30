// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// BBRv3 delivery-rate probing, RTT updates, pacing rate, and path reset.

///|
fn Bbr::start_sampling(self : Bbr, now : Int64) -> Unit {
  self.sample_at = now
  self.sample_delivered = self.delivered
  if self.mode == ProbeRtt {
    self.probe_rtt_at = now
  }
}

///|
pub impl Control for Bbr with fn on_ack_at(self, size, now~) {
  if size == 0L {
    return
  }
  self.in_flight = if self.in_flight > size {
    self.in_flight - size
  } else {
    0L
  }
  self.delivered = self.delivered + size
  self.round_delivered = self.round_delivered + size
  if self.sample_at < 0L {
    self.start_sampling(now)
  }
  let elapsed = now - self.sample_at
  if elapsed >= self.min_rtt && elapsed > 0L {
    let rate = (self.delivered - self.sample_delivered).to_double() /
      elapsed.to_double()
    if rate > self.bw_hi {
      self.bw_hi = rate
    }
    if rate > self.btl_bw {
      self.btl_bw = rate
    }
    self.sample_delivered = self.delivered
    self.sample_at = now
    self.round_delivered = 0L
    self.round_lost = 0L
    if self.mode == Startup {
      if self.btl_bw >= self.full_bw * 1.25 {
        self.full_bw = self.btl_bw
        self.full_bw_count = 0
      } else {
        self.full_bw_count = self.full_bw_count + 1
        if self.full_bw_count >= 3 {
          self.mode = Drain
        }
      }
    }
  }
  if self.btl_bw > 0.0 &&
    self.min_rtt_at >= 0L &&
    self.mode != ProbeRtt &&
    now - self.min_rtt_at > 10_000_000L {
    self.mode = ProbeRtt
    self.probe_rtt_at = now
    self.probe_rtt_done = false
  }
  match self.mode {
    Startup => ()
    Drain =>
      if self.in_flight <= self.bdp() {
        self.mode = ProbeBw
        self.phase = Cruise
        self.cycle = 2
        self.cycle_at = now
      }
    ProbeBw =>
      if now - self.cycle_at >= self.min_rtt {
        self.cycle = self.cycle + 1
        self.cycle_at = now
        self.phase = match self.cycle % 4 {
          0 => Up
          1 => Down
          2 => Cruise
          _ => Refill
        }
      }
    ProbeRtt =>
      if now - self.probe_rtt_at >= probe_rtt_period && self.probe_rtt_done {
        self.min_rtt_at = now
        self.mode = ProbeBw
        self.phase = Cruise
        self.cycle = 2
        self.cycle_at = now
        self.bw_lo = 0.0
        self.inflight_lo = 1L << 60
      }
  }
  self.window = self.target()
}

///|
pub impl Control for Bbr with fn on_rtt(self, sample~, now~) {
  if sample <= 0L {
    return
  }
  if self.sample_at < 0L {
    self.start_sampling(now)
  }
  let first_probe_sample = self.mode == ProbeRtt && !self.probe_rtt_done
  if self.min_rtt_at < 0L || first_probe_sample || sample < self.min_rtt {
    self.min_rtt = sample
    self.min_rtt_at = now
    if self.mode == ProbeRtt {
      self.probe_rtt_done = true
    }
  }
}

///|
pub impl Control for Bbr with fn pacing_rate(self) {
  let bw = self.bandwidth()
  if bw <= 0.0 {
    None
  } else {
    Some(bw * self.gain())
  }
}

///|
pub impl Control for Bbr with fn on_new_path(self) {
  let fresh = Bbr::new(policy=self.policy)
  self.window = fresh.window
  self.btl_bw = fresh.btl_bw
  self.bw_hi = fresh.bw_hi
  self.bw_lo = fresh.bw_lo
  self.inflight_hi = fresh.inflight_hi
  self.inflight_lo = fresh.inflight_lo
  self.min_rtt = fresh.min_rtt
  self.min_rtt_at = fresh.min_rtt_at
  self.mode = fresh.mode
  self.phase = fresh.phase
  self.delivered = fresh.delivered
  self.sample_at = fresh.sample_at
  self.sample_delivered = fresh.sample_delivered
  self.round_delivered = fresh.round_delivered
  self.round_lost = fresh.round_lost
  self.full_bw = fresh.full_bw
  self.full_bw_count = fresh.full_bw_count
  self.cycle = fresh.cycle
  self.cycle_at = fresh.cycle_at
  self.probe_rtt_at = fresh.probe_rtt_at
  self.probe_rtt_done = fresh.probe_rtt_done
}

///|
pub extend Bbr with Control::{
  window,
  in_flight,
  on_sent,
  on_ack,
  on_ack_at,
  on_lost,
  on_congestion,
  on_persistent,
  on_rtt,
  pacing_rate,
}

///|
pub extend Mode with Debug::{to_repr}

///|
pub extend Mode with Eq::{not_equal, equal}

///|
pub extend ProbePhase with Debug::{to_repr}

///|
pub extend ProbePhase with Eq::{not_equal, equal}
