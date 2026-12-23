///|
/// Clamp a QUIC connection ID length to `[0, 20]` bytes.
pub fn clamp_cid_len(
  n : Int32,
) -> Int32 where {
  proof_ensure: r => valid_cid_len(r),
} {
  if n < 0 {
    0
  } else if n > 20 {
    20
  } else {
    n
  }
}

///|
/// Compute the remaining congestion window bytes after `in_flight`.
pub fn remaining_cwnd_bytes(
  in_flight : Int32,
  cwnd : Int32,
) -> Int32 where {
  proof_require: in_flight >= 0 && cwnd >= 0 && in_flight <= cwnd,
  proof_ensure: r => r >= 0 && in_flight + r == cwnd,
} {
  cwnd - in_flight
}

///|
/// Verify that a QUIC `ack_delay_exponent` lies in `[0, 20]`.
pub fn valid_ack_delay_exp(
  exp : Int32,
) -> Bool where {
  proof_require: exp >= 0 && exp <= 20,
  proof_ensure: r => r,
} {
  exp >= 0 && exp <= 20
}
