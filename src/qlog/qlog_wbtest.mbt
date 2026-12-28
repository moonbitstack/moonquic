// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "JsonSeqQlog emits RFC 7464 JSON-SEQ and RingQlog wraps chronologically" {
  let noop = NoopQlog::new()
  noop.record(
    1L,
    PacketSent(pn=0L, size=1200, space="initial", ack_eliciting=true),
  )
  let js = JsonSeqQlog::new()
  js.record(
    10L,
    MetricsUpdated(
      min_rtt=1000L,
      smoothed_rtt=1200L,
      cwnd=14720L,
      bytes_in_flight=1200L,
      pacing_rate=50000L,
    ),
  )
  assert_eq(js.count(), 1)
  let out = js.to_string()
  assert_true(out.has_prefix("\u{001e}{"))
  assert_true(out.contains("quic:metrics_updated"))
  let ring = RingQlog::new(cap=2)
  ring.record(1L, MtuUpdated(mtu=1200, phase="base"))
  ring.record(2L, MtuUpdated(mtu=1380, phase="search"))
  ring.record(3L, MtuUpdated(mtu=1452, phase="complete"))
  assert_eq(ring.length(), 2)
  let snap = ring.snapshot()
  assert_eq(snap[0].0, 2L)
  assert_eq(snap[1].0, 3L)
}
