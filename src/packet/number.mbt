// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC packet numbers (RFC 9000 §17.1 and Appendix A.2–A.3).

///|
/// The number of significant bits in `n` (`n > 0`).
fn bit_length(n : Int64) -> Int32 {
  let mut c = 0
  let mut x = n
  while x > 0L {
    c = c + 1
    x = x >> 1
  }
  c
}

///|
/// The number of bytes (1–4) needed to encode `full_pn` given `largest_acked`.
pub fn number_size(full_pn : Int64, largest_acked : Int64?) -> Int32 {
  let num_unacked = match largest_acked {
    Some(la) => full_pn - la
    None => full_pn + 1L
  }
  let min_bits = if num_unacked <= 0L { 1 } else { bit_length(num_unacked) }
  let nb = (min_bits + 7) / 8
  if nb < 1 {
    1
  } else if nb > 4 {
    4
  } else {
    nb
  }
}

///|
/// Encode `full_pn` as its truncated big-endian packet number (RFC 9000 A.2).
pub fn number(full_pn : Int64, largest_acked : Int64?, size? : Int32) -> Bytes {
  let nb = match size {
    Some(n) => n
    None => number_size(full_pn, largest_acked)
  }
  let buf = Buffer()
  for i = nb - 1; i >= 0; i = i - 1 {
    buf.write_byte((full_pn >> (i * 8)).to_byte())
  }
  buf.to_bytes()
}

///|
/// Recover the full packet number from `truncated_pn` of `pn_nbits` bits (RFC 9000 A.3).
pub fn read_number(
  largest_pn : Int64,
  truncated_pn : Int64,
  pn_nbits : Int32,
) -> Int64 {
  let expected = largest_pn + 1L
  let pn_win = 1L << pn_nbits
  let pn_hwin = pn_win >> 1
  let pn_mask = pn_win - 1L
  let candidate = (expected & pn_mask.lnot()) | truncated_pn
  if candidate <= expected - pn_hwin && candidate < (1L << 62) - pn_win {
    candidate + pn_win
  } else if candidate > expected + pn_hwin && candidate >= pn_win {
    candidate - pn_win
  } else {
    candidate
  }
}
