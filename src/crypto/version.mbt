// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC cipher suites (RFC 9001 §5.1, §5.3, §6.6) and version constants (RFC 9369).

///|
/// The cipher a packet is protected with (RFC 9001 §5.1, §5.3, §5.4.3, §6.6).
pub(all) struct Suite {
  digest : @keys.Digest
  key : Int32
  iv : Int32
  hp : Int32
  tag : Int32
  conf_limit : UInt64
  int_limit : UInt64
  aead : (Bytes) -> &@spec.Aead
  mask : (Bytes, BytesView) -> Bytes
}

///|
/// AEAD_AES_128_GCM with SHA-256 (RFC 9001 §5.2, §6.6: 2^23 conf, 2^52 integ).
pub let suite : Suite = {
  digest: Sha256,
  key: 16,
  iv: 12,
  hp: 16,
  tag: 16,
  conf_limit: 1UL << 23,
  int_limit: 1UL << 52,
  aead: aes_gcm,
  mask: aes_mask,
}

///|
/// AEAD_AES_256_GCM with SHA-384 (RFC 9001 §5.3, §6.6).
pub let aes256 : Suite = { ..suite, digest: Sha384, key: 32, hp: 32, }

///|
/// AEAD_AES_128_CCM with SHA-256 (RFC 9001 §5.3, §6.6: 2^21.5 conf, 2^23.5 integ).
pub let ccm : Suite = {
  ..suite,
  conf_limit: 2_965_820UL,
  int_limit: 11_863_283UL,
  aead: aes_ccm,
}

///|
/// AEAD_CHACHA20_POLY1305 with SHA-256 (RFC 9001 §5.3, §5.4.4, §6.6: 2^36 integ).
pub let chacha20 : Suite = {
  ..suite,
  key: 32,
  hp: 32,
  conf_limit: 1UL << 62,
  int_limit: 1UL << 36,
  aead: chacha_poly,
  mask: chacha_mask,
}

///|
/// A suite by name, each part defaulting to the AES-128-GCM preset.
pub fn Suite::new(
  digest~ : @keys.Digest = Sha256,
  key~ : Int32 = 16,
  iv~ : Int32 = 12,
  hp~ : Int32 = 16,
  tag~ : Int32 = 16,
  conf_limit~ : UInt64 = 1UL << 23,
  int_limit~ : UInt64 = 1UL << 52,
  aead~ : (Bytes) -> &@spec.Aead = aes_gcm,
  mask~ : (Bytes, BytesView) -> Bytes = aes_mask,
) -> Suite {
  { digest, key, iv, hp, tag, conf_limit, int_limit, aead, mask, }
}

///|
/// How many bytes of ciphertext a header-protection mask is sampled from (RFC 9001 §5.4.2).
pub let sample : Int32 = 16

///|
/// Whether `encrypted` packets under one key have reached the RFC 9001 §6.6 confidentiality limit.
pub fn Suite::needs_key_update(self : Suite, encrypted : UInt64) -> Bool {
  encrypted >= self.conf_limit
}

///|
/// Whether `failed_opens` decryption failures have reached the RFC 9001 §6.6 integrity limit.
pub fn Suite::integrity_exhausted(self : Suite, failed_opens : UInt64) -> Bool {
  failed_opens >= self.int_limit
}

///|
/// AES-GCM over a key of the length the caller passes.
pub fn aes_gcm(key : Bytes) -> &@spec.Aead {
  let cipher = @aes.Cipher::new(key[:]) catch {
    _ => abort("moonquic: \{key.length()} bytes is not an AES key")
  }
  @gcm.Gcm::new(cipher) catch {
    _ => abort("moonquic: GCM refused the AES cipher")
  }
}

///|
/// AES-128-CCM with a sixteen-byte tag.
pub fn aes_ccm(key : Bytes) -> &@spec.Aead {
  let cipher = @aes.Cipher::new(key[:]) catch {
    _ => abort("moonquic: \{key.length()} bytes is not an AES key")
  }
  @ccm.Ccm::new(cipher) catch {
    _ => abort("moonquic: CCM refused the AES cipher")
  }
}

///|
/// The AES header-protection mask (RFC 9001 §5.4.3).
pub fn aes_mask(hp : Bytes, sample : BytesView) -> Bytes {
  let cipher = @aes.Cipher::new(hp[:]) catch {
    _ => abort("moonquic: \{hp.length()} bytes is not an AES key")
  }
  cipher.encrypt(sample)[0:5].to_owned()
}

///|
/// ChaCha20-Poly1305 over a 32-byte key.
pub fn chacha_poly(key : Bytes) -> &@spec.Aead {
  @chachapoly.ChaChaPoly::new(key[:]) catch {
    _ => abort("moonquic: \{key.length()} bytes is not a ChaCha20 key")
  }
}

///|
/// The ChaCha20 header-protection mask (RFC 9001 §5.4.4).
pub fn chacha_mask(hp : Bytes, sample : BytesView) -> Bytes {
  let counter = sample[0].to_uint() |
    (sample[1].to_uint() << 8) |
    (sample[2].to_uint() << 16) |
    (sample[3].to_uint() << 24)
  let block = @chacha20.Cipher::new(hp[:]).block(counter, sample[4:16]) catch {
    _ => abort("moonquic: \{hp.length()} bytes is not a ChaCha20 key")
  }
  block[0:5].to_owned()
}

///|
/// The constants a QUIC version fixes (RFC 9001 §5.2, §5.8, RFC 9369 §3.3).
#derive(Eq, Debug)
pub(all) struct Version {
  salt : Bytes
  key : Bytes
  iv : Bytes
  hp : Bytes
  ku : Bytes
  retry : Bytes
  nonce : Bytes
}

///|
/// QUIC version 1 (RFC 9001 §5.2 and §5.8).
pub let version : Version = {
  salt: b"\x38\x76\x2c\xf7\xf5\x59\x34\xb3\x4d\x17\x9a\xe6\xa4\xc8\x0c\xad\xcc\xbb\x7f\x0a",
  key: b"quic key",
  iv: b"quic iv",
  hp: b"quic hp",
  ku: b"quic ku",
  retry: b"\xbe\x0c\x69\x0b\x9f\x66\x57\x5a\x1d\x76\x6b\x54\xe3\x68\xc8\x4e",
  nonce: b"\x46\x15\x99\xd3\x5d\x63\x2b\xf2\x23\x98\x25\xbb",
}

///|
/// QUIC version 2 (RFC 9369 §3.3, Appendix A.5).
pub let version2 : Version = {
  salt: b"\x0d\xed\xe3\xde\xf7\x00\xa6\xdb\x81\x93\x81\xbe\x6e\x26\x9d\xcb\xf9\xbd\x2e\xd9",
  key: b"quicv2 key",
  iv: b"quicv2 iv",
  hp: b"quicv2 hp",
  ku: b"quicv2 ku",
  retry: b"\x8f\xb4\xb0\x1b\x56\xac\x48\xe2\x60\xfb\xcb\xce\xad\x7c\xcc\x92",
  nonce: b"\xd8\x69\x69\xbc\x2d\x7c\x6d\x99\x90\xef\xb0\x4a",
}

///|
/// The constants of the version a long header carries, or `None` if unknown.
pub fn Version::of(number : UInt32) -> Version? {
  if number == @packet.version1 {
    Some(version)
  } else if number == @packet.version2 {
    Some(version2)
  } else {
    None
  }
}

///|
/// A version's constants by name, each defaulting to version 1's.
pub fn Version::new(
  salt~ : Bytes = version.salt,
  key~ : Bytes = version.key,
  iv~ : Bytes = version.iv,
  hp~ : Bytes = version.hp,
  ku~ : Bytes = version.ku,
  retry~ : Bytes = version.retry,
  nonce~ : Bytes = version.nonce,
) -> Version {
  { salt, key, iv, hp, ku, retry, nonce, }
}

///|
pub extend Version with Debug::{to_repr}

///|
pub extend Version with Eq::{not_equal, equal}
