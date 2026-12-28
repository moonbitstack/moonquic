// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "ECN tracker validates capable path and detects bleaching" {
  let t = EcnTracker::new(validation_threshold=2)
  assert_eq(t.state(), Testing)
  t.on_sent_ect0()
  assert_false(t.on_ack(ect0=1UL, ect1=0UL, ce=0UL, newly_acked=true))
  assert_eq(t.state(), Testing)
  t.on_sent_ect0()
  assert_true(t.on_ack(ect0=1UL, ect1=0UL, ce=1UL, newly_acked=true))
  assert_eq(t.state(), Capable)
  assert_eq(t.ce_count(), 1UL)
  // Bleaching: newly acked packet with zero increment fails ECN validation.
  t.on_sent_ect0()
  assert_false(t.on_ack(ect0=1UL, ect1=0UL, ce=1UL, newly_acked=true))
  assert_eq(t.state(), Failed)
  assert_false(t.should_mark())
}

///|
test "State::on_ack triggers congestion response on valid ECN CE signal" {
  let st = State::new()
  let initial_cwnd = st.window()
  st.ecn_tracker().on_sent_ect0()
  st.on_sent(0L, at=0L, size=1200L)
  let ack : @frame.Frame = AckEcn(
    largest=0UL,
    delay=0UL,
    first_range=0UL,
    ranges=[],
    ect0=0UL,
    ect1=0UL,
    ce=1UL,
  )
  let lost = st.on_ack(ack, 10_000L, ack_delay=0L)
  assert_eq(lost.length(), 0)
  assert_true(st.window() < initial_cwnd)
}
