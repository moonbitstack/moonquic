// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "Config::resolve merges Preset < Config < Flat via moonknob" {
  let c = Config::resolve(
    preset=Bulk,
    idle_timeout=42_000_000L,
    max_path_id=4UL,
  )
  assert_eq(c.initial_max_data, 16_777_216UL)
  assert_eq(c.idle_timeout, 42_000_000L)
  assert_eq(c.max_path_id, 4UL)
  assert_eq(Config::preset(LowMemory).streams_bidi, 16UL)
  assert_eq(Config::preset(Interactive).max_ack_delay, 10_000L)
}

///|
test "PreferredAddress encodes and decodes with @moonip" {
  let v4 = @moonip.AddrPort::parse("192.0.2.1:4433")
  let v6 = @moonip.AddrPort::parse("[2001:db8::1]:4433")
  let pref : Preferred = {
    ipv4: Some(v4),
    ipv6: Some(v6),
    cid: b"\x01\x02\x03\x04",
    reset_token: Bytes::make(16, b'\xaa'),
  }
  let p = pref.to_param()
  assert_eq(p.kind, PreferredAddress)
  let back = Preferred::decode(p.value[:]).unwrap()
  assert_eq(back, pref)
  assert_eq(back.pick(), Some(v6))
}

///|
test "GREASE policy and MultipathScheduler strategies" {
  assert_true(choose_fixed_bit(false, false))
  assert_false(choose_fixed_bit(true, false))
  assert_true(choose_spin_bit(true, true))
  assert_false(choose_spin_bit(false, true))
  assert_eq(grease_code(0UL), 27UL)
  assert_eq(grease_code(1UL), 58UL)
  assert_true(peer_greases_bit([grease_quic_bit_param()][:]))
  let metrics : Array[PathMetric] = [
    {
      path_id: 0UL,
      rtt_us: 60_000L,
      available: true,
      validated: true,
      can_send: true,
    },
    {
      path_id: 1UL,
      rtt_us: 10_000L,
      available: true,
      validated: true,
      can_send: true,
    },
    {
      path_id: 2UL,
      rtt_us: 5_000L,
      available: false,
      validated: true,
      can_send: true,
    },
  ]
  assert_eq(MinRtt::new().pick(metrics[:]), [1UL])
  assert_eq(Redundant::new().pick(metrics[:]), [0UL, 1UL])
  let rr = RoundRobin::new()
  assert_eq(rr.pick(metrics[:]), [0UL])
  assert_eq(rr.pick(metrics[:]), [1UL])
}
