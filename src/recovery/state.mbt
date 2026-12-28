// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Recovery state engine combining RTT, Flight, Control, and ECN validation (RFC 9002).

///|
/// A sender's recovery state for one packet-number space.
pub struct State {
  rtt : Rtt
  flight : Flight
  control : &Control
  policy : Policy
  ecn : EcnTracker
  mut pto_count : Int32
  mut last_sent : Int64
}

///|
pub fn State::new(policy~ : Policy = policy, control? : &Control) -> State {
  {
    rtt: Rtt::new(),
    flight: Flight::new(),
    control: match control {
      Some(c) => c
      None => NewReno::new(policy~)
    },
    policy,
    ecn: EcnTracker::new(),
    pto_count: 0,
    last_sent: -1L,
  }
}

///|
pub fn State::on_new_path(self : State) -> Unit {
  self.rtt.reset()
  self.control.on_new_path()
  self.ecn.reset()
  self.pto_count = 0
}

///|
pub fn State::on_sent(
  self : State,
  pn : Int64,
  at~ : Int64,
  size~ : Int64,
) -> Unit {
  self.flight.on_sent(pn, at~, size~)
  self.control.on_sent(size)
  self.last_sent = at
}

///|
/// Record an ACK frame, sample RTT, detect losses, and feed valid ECN CE deltas to `control`.
pub fn State::on_ack(
  self : State,
  frame : @frame.Frame,
  now : Int64,
  ack_delay~ : Int64,
) -> Array[Int64] raise @frame.Refused {
  let ranges = frame.acked()
  if ranges.length() == 0 {
    return []
  }
  let mut largest = -1L
  for r in ranges {
    if r.1.reinterpret_as_int64() > largest {
      largest = r.1.reinterpret_as_int64()
    }
  }
  let signed = ranges.map(r => {
    (r.0.reinterpret_as_int64(), r.1.reinterpret_as_int64())
  })
  let was = self.flight.largest_acked()
  let sample_at = self.flight.time_of(largest)
  let freed = self.flight.on_ack(signed)
  self.control.on_ack_at(freed, now~)
  if freed > 0L {
    self.pto_count = 0
  }
  match sample_at {
    Some(at) =>
      if largest > was {
        self.rtt.sample(now - at, ack_delay~, policy=self.policy)
        self.control.on_rtt(sample=now - at, now~)
      }
    None => ()
  }
  match frame {
    AckEcn(ect0~, ect1~, ce~, ..) | PathAckEcn(ect0~, ect1~, ce~, ..) =>
      if self.ecn.on_ack(ect0~, ect1~, ce~, newly_acked=freed > 0L) {
        self.control.on_congestion(at=self.last_sent, now~)
      }
    _ => ()
  }
  let lost = self.flight.lost(
    now,
    packets=self.policy.packets,
    time=self.rtt.threshold(policy=self.policy),
  )
  if lost.length() > 0 {
    let mut earliest = lost[0].at
    let mut latest = lost[0].at
    for p in lost {
      self.control.on_lost(p.size)
      if p.at < earliest {
        earliest = p.at
      }
      if p.at > latest {
        latest = p.at
      }
    }
    self.control.on_congestion(at=earliest, now~)
    if lost.length() >= 2 &&
      latest - earliest >
      self.rtt.pto(policy=self.policy) * self.policy.persistent {
      self.control.on_persistent()
    }
  }
  lost.map(p => p.pn)
}

///|
pub fn State::can_send(self : State, bytes : Int64) -> Bool {
  can_send(self.control, bytes)
}

///|
pub fn State::window(self : State) -> Int64 {
  self.control.window()
}

///|
pub fn State::in_flight(self : State) -> Int64 {
  self.control.in_flight()
}

///|
pub fn State::rtt(self : State) -> Rtt {
  self.rtt
}

///|
pub fn State::ecn_tracker(self : State) -> EcnTracker {
  self.ecn
}

///|
pub fn State::pacing_rate(self : State) -> Double {
  if self.control.pacing_rate() is Some(rate) && rate > 0.0 {
    return rate
  }
  let smoothed = if self.rtt.smoothed() > 0L {
    self.rtt.smoothed()
  } else {
    self.policy.initial_rtt
  }
  self.control.window().to_double() / (smoothed.to_double() * 1.25)
}

///|
pub fn State::pto(self : State) -> Int64 {
  self.rtt.pto(policy=self.policy)
}

///|
pub fn State::pto_count(self : State) -> Int32 {
  self.pto_count
}

///|
pub fn State::pto_deadline(self : State) -> Int64? {
  if self.flight.outstanding().length() == 0 {
    None
  } else {
    Some(self.last_sent + self.pto() * exp2(self.pto_count))
  }
}

///|
pub fn State::on_pto(self : State) -> Unit {
  self.pto_count = self.pto_count + 1
}

///|
pub fn State::outstanding(self : State) -> Array[Int64] {
  self.flight.outstanding()
}

///|
fn exp2(n : Int32) -> Int64 {
  let mut r = 1L
  for _i = 0; _i < n; _i = _i + 1 {
    r = r * 2L
  }
  r
}
