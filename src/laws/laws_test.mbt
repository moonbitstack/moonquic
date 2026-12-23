///|
test "moonquic formal laws" {
  assert_eq(@laws.clamp_cid_len(-1), 0)
  assert_eq(@laws.clamp_cid_len(32), 20)
  assert_eq(@laws.clamp_cid_len(8), 8)
  assert_eq(@laws.remaining_cwnd_bytes(1200, 14720), 13520)
  assert_true(@laws.valid_ack_delay_exp(3))
}
