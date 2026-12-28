// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "RFC 9218 priority drains urgency 0 before urgency 5 and interleaves incremental" {
  let sched = Scheduler::new(Budget::new(100_000UL, 100_000UL), frame=100UL)
  sched.queue(0UL, 200UL)
  sched.set_priority(0UL, Priority::new(urgency=5, incremental=false))
  sched.queue(4UL, 200UL)
  sched.set_priority(4UL, Priority::new(urgency=0, incremental=false))
  assert_eq(sched.next().unwrap().stream, 4UL)
  assert_eq(sched.next().unwrap().stream, 4UL)
  assert_eq(sched.next().unwrap().stream, 0UL)
  assert_eq(sched.next().unwrap().stream, 0UL)
  // Incremental streams at same urgency interleave round-robin.
  sched.queue(8UL, 200UL)
  sched.queue(12UL, 200UL)
  sched.set_priority(8UL, Priority::new(urgency=2, incremental=true))
  sched.set_priority(12UL, Priority::new(urgency=2, incremental=true))
  let a = sched.next().unwrap().stream
  let b = sched.next().unwrap().stream
  assert_true(a != b)
}
