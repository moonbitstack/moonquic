// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "DPLPMTUD binary search converges to link MTU 1380 and falls back on black hole" {
  let link_mtu = 1380
  let s = MtuSearcher::new(base_mtu=1200, max_mtu=1452, max_probes=2)
  let mut pn = 0L
  while s.next_probe() is Some(size) {
    s.on_probe_sent(pn, size)
    if size <= link_mtu {
      assert_true(s.on_probe_acked(pn))
    } else {
      assert_true(s.on_probe_lost(pn))
      s.on_probe_sent(pn + 1L, size)
      assert_true(s.on_probe_lost(pn + 1L))
      pn = pn + 1L
    }
    pn = pn + 1L
  }
  assert_eq(s.current_mtu(), link_mtu)
  assert_eq(s.phase(), SearchComplete)
  assert_false(s.on_black_hole_signal(1380, threshold=3))
  assert_false(s.on_black_hole_signal(1380, threshold=3))
  assert_true(s.on_black_hole_signal(1380, threshold=3))
  assert_eq(s.current_mtu(), 1200)
  assert_eq(s.phase(), Error)
}
