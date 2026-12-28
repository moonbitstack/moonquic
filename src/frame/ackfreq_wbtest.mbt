// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "ImmediateAck and AckFrequency round-trip" {
  let f1 : Frame = ImmediateAck
  let b1 = encode(f1)
  let (d1, n1) = decode(b1[:])
  assert_eq(d1, f1)
  assert_eq(n1, b1.length())
  assert_true(elicits_ack(f1))
  let f2 : Frame = AckFrequency(
    seq=2UL,
    tolerance=3UL,
    max_delay=25_000UL,
    reordering=1UL,
  )
  let b2 = encode(f2)
  let (d2, n2) = decode(b2[:])
  assert_eq(d2, f2)
  assert_eq(n2, b2.length())
  assert_true(elicits_ack(f2))
}

///|
test "GREASE frame type check and Refused error class" {
  assert_true(is_grease_type(27UL))
  assert_true(is_grease_type(58UL))
  assert_false(is_grease_type(1UL))
  let err : Refused = Malformed("bad")
  assert_eq(@moonward.ErrorClassified::error_class(err), @moonward.Refused)
}
