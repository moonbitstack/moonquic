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

///|
/// Remaining unvalidated anti-amplification send budget (RFC 9000 §8.1: `tx <= 3 * rx`).
pub fn amp_budget(
  tx : Int32,
  rx : Int32,
) -> Int32 where {
  proof_require: tx >= 0 && rx >= 0 && rx <= 100000000 && tx <= 3 * rx,
  proof_ensure: r => r >= 0 && amplification_ok(tx + r, rx),
} {
  3 * rx - tx
}

///|
/// Clamp an outbound write length against the anti-amplification ceiling.
pub fn clamp_amp_send(
  want : Int32,
  tx : Int32,
  rx : Int32,
) -> Int32 where {
  proof_require: want >= 0 &&
  tx >= 0 &&
  rx >= 0 &&
  rx <= 100000000 &&
  tx <= 3 * rx,
  proof_ensure: r => r >= 0 && r <= want && amplification_ok(tx + r, rx),
} {
  let left = 3 * rx - tx
  if want <= left {
    want
  } else {
    left
  }
}

///|
/// Stream flow-control conservation: advancing `consumed` up to `received` preserves ordering.
pub fn advance_consumed(
  consumed : Int32,
  received : Int32,
  limit : Int32,
  step : Int32,
) -> Int32 where {
  proof_require: flow_ordered(consumed, received, limit) && step >= 0,
  proof_ensure: r => flow_ordered(r, received, limit) && r >= consumed,
} {
  let avail = received - consumed
  if step <= avail {
    consumed + step
  } else {
    received
  }
}

///|
/// Check whether sending `sent` packets stays strictly below an AEAD confidentiality bound.
pub fn key_within_limit(
  sent : Int32,
  limit : Int32,
) -> Bool where {
  proof_require: sent >= 0 && limit > 0,
  proof_ensure: r => r == (sent < limit),
} {
  sent < limit
}

///|
/// Remaining packets before reaching the AEAD confidentiality ceiling without underflow.
pub fn key_remaining(
  sent : Int32,
  limit : Int32,
) -> Int32 where {
  proof_require: sent >= 0 && limit > 0 && sent <= limit,
  proof_ensure: r => r >= 0 && sent + r == limit,
} {
  limit - sent
}

///|
/// Truncated packet-number distance inside a half-window preserves monotonic ordering.
pub fn pn_window_in_bounds(
  expected : Int32,
  candidate : Int32,
  half_win : Int32,
) -> Bool where {
  proof_require: half_win > 0 && expected >= half_win && candidate >= 0,
  proof_ensure: r => {
    r == (candidate > expected - half_win && candidate <= expected + half_win)
  },
} {
  candidate > expected - half_win && candidate <= expected + half_win
}
