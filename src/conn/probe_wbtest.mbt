// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "an ACK after PTO but before polling cancels both STREAM and control copies" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_control(MaxData(100UL))
  s.queue_stream(2UL, b"xyz")
  s.queue_fin(2UL)
  let _ = s.poll_send(0L).unwrap()
  let due = s.recovery.pto_deadline().unwrap()
  assert_true(s.on_pto_timeout(due))
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), due + 1L)
  assert_eq(s.buffered(2UL), 0UL)
  assert_eq(s.poll_send(due + 2L), None)
}

///|
test "the original and its PTO probe settle a partial write only once" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"abcdef")
  s.queue_fin(2UL)
  let _ = s.poll_send(0L).unwrap()
  let due = s.recovery.pto_deadline().unwrap()
  assert_true(s.on_pto_timeout(due))
  let (probe, _) = s.poll_send(due).unwrap()
  assert_eq(probe, 1L)
  s.on_ack(Ack(largest=0UL, delay=0UL, first_range=0UL, ranges=[]), due + 1L)
  assert_eq(s.buffered(2UL), 2UL)
  s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), due + 2L)
  assert_eq(s.buffered(2UL), 2UL)
  let (_, tail) = s.poll_send(due + 3L).unwrap()
  assert_true(tail[0] is Stream(offset=4UL, data=b"ef", fin=true, ..))
}

///|
test "after repeated PTO only the newest unacknowledged copy is requeued" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"xyz")
  let _ = s.poll_send(0L).unwrap()
  for _ in 0..<2 {
    let due = s.recovery.pto_deadline().unwrap()
    assert_true(s.on_pto_timeout(due))
    assert_true(s.poll_send(due).unwrap().1[0] is Stream(offset=0UL, ..))
    assert_eq(s.poll_send(due).unwrap().1, [Ping])
  }
  let now = s.recovery.pto_deadline().unwrap()
  s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), now)
  assert_eq(s.buffered(2UL), 0UL)
  assert_true(s.on_pto_timeout(s.recovery.pto_deadline().unwrap()))
  assert_eq(s.poll_send(s.recovery.pto_deadline().unwrap()).unwrap().1, [Ping])
}

///|
test "a probe ACK cancels the old packet's retransmission on time-threshold loss" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"xyz")
  s.queue_fin(2UL)
  let _ = s.poll_send(0L).unwrap()
  let due = s.recovery.pto_deadline().unwrap()
  assert_true(s.on_pto_timeout(due))
  let _ = s.poll_send(due).unwrap()
  s.on_ack(Ack(largest=1UL, delay=0UL, first_range=0UL, ranges=[]), due + 1000L)
  assert_eq(s.buffered(2UL), 0UL)
  assert_eq(s.outstanding(), [])
  assert_eq(s.poll_send(due + 1001L), None)
}

///|
test "requeueing early data with two copies in flight schedules just one 1-RTT copy" {
  let s = Sender::new(10000UL, 10000UL, 1200L, 25000L, 1000L, 4UL)
  s.queue_stream(2UL, b"xyz")
  s.queue_fin(2UL)
  let _ = s.poll_send(0L, zero=true).unwrap()
  let due = s.recovery.pto_deadline().unwrap()
  assert_true(s.on_pto_timeout(due))
  let _ = s.poll_send(due, zero=true).unwrap()
  s.requeue_all()
  let (_, frames) = s.poll_send(due + 1L).unwrap()
  assert_true(frames[0] is Stream(data=b"xyz", fin=true, ..))
  assert_eq(s.poll_send(due + 2L), None)
  s.on_ack(Ack(largest=2UL, delay=0UL, first_range=0UL, ranges=[]), due + 1000L)
  assert_eq(s.buffered(2UL), 0UL)
}
