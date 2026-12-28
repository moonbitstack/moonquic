// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9287 grease_quic_bit, GREASE transport parameters/frames, and spin-bit privacy policy.

///|
/// RFC 9287 `grease_quic_bit` transport parameter code (`0x2ab2`).
pub let grease_quic_bit_code : UInt64 = 0x2ab2UL

///|
/// Build the RFC 9287 `grease_quic_bit` zero-length transport parameter.
pub fn grease_quic_bit_param() -> Param {
  Param::flag(Other(grease_quic_bit_code))
}

///|
/// Whether a transport parameter list advertises RFC 9287 `grease_quic_bit`.
pub fn peer_greases_bit(params : ArrayView[Param]) -> Bool {
  find(params, Other(grease_quic_bit_code)) is Some(_)
}

///|
/// Anti-ossification and privacy policy for an endpoint.
#derive(Eq, Debug)
pub(all) struct GreasePolicy {
  grease_bit : Bool
  grease_params : Bool
  spin_bit : Bool
}

///|
pub fn GreasePolicy::default() -> GreasePolicy {
  { grease_bit: false, grease_params: false, spin_bit: false, }
}

///|
pub fn GreasePolicy::new(
  grease_bit~ : Bool = false,
  grease_params~ : Bool = false,
  spin_bit~ : Bool = false,
) -> GreasePolicy {
  { grease_bit, grease_params, spin_bit, }
}

///|
/// Compute the RFC 9000 §18.1 reserved GREASE parameter code `31 * n + 27`.
pub fn grease_code(n : UInt64) -> UInt64 {
  31UL * n + 27UL
}

///|
/// Choose the short-header fixed bit: always `true` unless the peer advertised `grease_quic_bit`.
pub fn choose_fixed_bit(peer_allows_grease : Bool, coin_flip : Bool) -> Bool {
  if peer_allows_grease {
    coin_flip
  } else {
    true
  }
}

///|
/// Choose the RFC 9000 §17.4 spin bit respecting the privacy policy.
pub fn choose_spin_bit(enabled : Bool, raw : Bool) -> Bool {
  if enabled {
    raw
  } else {
    false
  }
}

///|
pub extend GreasePolicy with Debug::{to_repr}

///|
pub extend GreasePolicy with Eq::{not_equal, equal}
