// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC packet-protection key derivation, key update, and AEAD nonces (RFC 9001 §5–§6).

///|
/// One direction's packet-protection keys (RFC 9001 §5.1).
pub(all) struct Keys {
  key : Bytes
  iv : Bytes
  hp : Bytes
  suite : Suite
}

///|
pub impl Eq for Keys with fn equal(self, other) {
  self.key == other.key && self.iv == other.iv && self.hp == other.hp
}

///|
pub impl @debug.Debug for Keys with fn to_repr(self) {
  @debug.Repr((self.key, self.iv, self.hp))
}

///|
/// The keys a traffic secret expands to (RFC 9001 §5.1).
pub fn Keys::of(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  let expand = (label : Bytes, len : Int32) => {
    @keys.expand_label(secret, label[:], b""[:], len~, digest=suite.digest)
  }
  {
    key: expand(version.key, suite.key),
    iv: expand(version.iv, suite.iv),
    hp: expand(version.hp, suite.hp),
    suite,
  }
}

///|
/// The Initial secret both endpoints share (RFC 9001 §5.2).
pub fn secret(
  dcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bytes {
  @keys.extract(version.salt[:], dcid, digest=suite.digest)
}

///|
/// The client's and server's Initial keys, in that order (RFC 9001 §5.2).
pub fn initial(
  dcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> (Keys, Keys) {
  let shared = secret(dcid, suite~, version~)
  let side = (label : Bytes) => {
    @keys.expand_label(
      shared[:],
      label[:],
      b""[:],
      len=suite.digest.size(),
      digest=suite.digest,
    )
  }
  (
    Keys::of(side(b"client in")[:], suite~, version~),
    Keys::of(side(b"server in")[:], suite~, version~),
  )
}

///|
/// This endpoint's Handshake-space keys (RFC 9001 §5.2).
pub fn handshake(
  handshake_secret : BytesView,
  transcript : BytesView,
  client~ : Bool,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  let secret = if client {
    @keys.client_handshake(handshake_secret, transcript, digest=suite.digest)
  } else {
    @keys.server_handshake(handshake_secret, transcript, digest=suite.digest)
  }
  Keys::of(secret[:], suite~, version~)
}

///|
/// This endpoint's Application (1-RTT) keys (RFC 9001 §5.2).
pub fn application(
  master : BytesView,
  transcript : BytesView,
  client~ : Bool,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  let secret = if client {
    @keys.client_application(master, transcript, digest=suite.digest)
  } else {
    @keys.server_application(master, transcript, digest=suite.digest)
  }
  Keys::of(secret[:], suite~, version~)
}

///|
/// A 0-RTT packet's keys from the client's early traffic secret (RFC 9001 §5.2).
pub fn zero_rtt(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Keys {
  Keys::of(secret, suite~, version~)
}

///|
/// The next generation's 1-RTT traffic secret (RFC 9001 §6.1).
pub fn update(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bytes {
  @keys.expand_label(
    secret,
    version.ku[:],
    b""[:],
    len=suite.digest.size(),
    digest=suite.digest,
  )
}

///|
/// Roll to the next key generation.
pub fn next(
  secret : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> (Bytes, Keys) {
  let rolled = update(secret, suite~, version~)
  (rolled, Keys::of(rolled[:], suite~, version~))
}

///|
/// The AEAD nonce for a packet number on path 0 (RFC 9001 §5.3).
pub fn Keys::nonce(self : Keys, number : Int64) -> Bytes {
  path_nonce(self.iv[:], 0UL, number)
}

///|
/// The AEAD nonce for a packet on path `path` (draft-ietf-quic-multipath §2.4).
pub fn Keys::nonce_at(self : Keys, path : UInt64, number : Int64) -> Bytes {
  path_nonce(self.iv[:], path, number)
}

///|
fn path_nonce(iv : BytesView, path : UInt64, number : Int64) -> Bytes {
  let n = iv.length()
  let buf = Buffer()
  for i = 0; i < n; i = i + 1 {
    let at = n - 1 - i
    let byte = if at >= 8 {
      if at < 12 {
        ((path >> ((at - 8) * 8)) & 0xffUL).to_int()
      } else {
        0
      }
    } else {
      ((number >> (at * 8)) & 0xffL).to_int()
    }
    buf.write_byte((iv[i].to_int() ^ byte).to_byte())
  }
  buf.to_bytes()
}

///|
/// Tracks per-key packet encryption and decryption-failure counts (RFC 9001 §6.6).
pub struct Usage {
  mut encrypted : UInt64
  mut failed_opens : UInt64
  suite : Suite
}

///|
pub fn Usage::new(suite~ : Suite = suite) -> Usage {
  { encrypted: 0UL, failed_opens: 0UL, suite, }
}

///|
pub fn Usage::on_encrypt(self : Usage) -> Unit {
  self.encrypted = self.encrypted + 1UL
}

///|
pub fn Usage::on_open_fail(self : Usage) -> Unit {
  self.failed_opens = self.failed_opens + 1UL
}

///|
pub fn Usage::reset_encrypt(self : Usage) -> Unit {
  self.encrypted = 0UL
}

///|
pub fn Usage::encrypted(self : Usage) -> UInt64 {
  self.encrypted
}

///|
pub fn Usage::failed_opens(self : Usage) -> UInt64 {
  self.failed_opens
}

///|
pub fn Usage::needs_key_update(self : Usage) -> Bool {
  self.suite.needs_key_update(self.encrypted)
}

///|
pub fn Usage::integrity_exhausted(self : Usage) -> Bool {
  self.suite.integrity_exhausted(self.failed_opens)
}

///|
pub extend Keys with Debug::{to_repr}

///|
pub extend Keys with Eq::{not_equal, equal}
