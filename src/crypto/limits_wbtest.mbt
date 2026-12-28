// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "RFC 9001 §6.6 AEAD usage limits across suites" {
  let tiny = Suite::new(conf_limit=2UL, int_limit=3UL)
  let usage = Usage::new(suite=tiny)
  assert_false(usage.needs_key_update())
  usage.on_encrypt()
  assert_false(usage.needs_key_update())
  usage.on_encrypt()
  assert_true(usage.needs_key_update())
  usage.reset_encrypt()
  assert_eq(usage.encrypted(), 0UL)
  assert_false(usage.integrity_exhausted())
  usage.on_open_fail()
  usage.on_open_fail()
  usage.on_open_fail()
  assert_true(usage.integrity_exhausted())
  assert_eq(suite.conf_limit, 1UL << 23)
  assert_eq(suite.int_limit, 1UL << 52)
  assert_eq(chacha20.int_limit, 1UL << 36)
  assert_true(ccm.conf_limit < suite.conf_limit)
}
