// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Retry integrity tags (RFC 9001 §5.8) and address-validation token tags.

///|
/// A Retry packet's integrity tag (RFC 9001 §5.8).
pub fn retry_tag(
  body : BytesView,
  odcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bytes {
  let pseudo = Buffer()
  pseudo.write_byte(odcid.length().to_byte())
  pseudo.write_bytesview(odcid)
  pseudo.write_bytesview(body)
  (suite.aead)(version.retry).seal(
    nonce=version.nonce[:],
    plain=b""[:],
    aad=pseudo.to_bytes()[:],
  )
}

///|
/// Whether a Retry packet's trailing integrity tag is valid for `odcid`.
pub fn retry_ok(
  packet : BytesView,
  odcid : BytesView,
  suite~ : Suite = suite,
  version~ : Version = version,
) -> Bool {
  if packet.length() < suite.tag {
    return false
  }
  let cut = packet.length() - suite.tag
  let want = retry_tag(packet[0:cut], odcid, suite~, version~)
  if want.length() != suite.tag {
    return false
  }
  let mut diff = 0
  for i = 0; i < suite.tag; i = i + 1 {
    diff = diff | (want[i].to_int() ^ packet[cut + i].to_int())
  }
  diff == 0
}

///|
/// A tag binding `body` to `key` for an address validation token (RFC 9000 §8.1.2).
pub fn token_tag(
  key : BytesView,
  body : BytesView,
  suite~ : Suite = suite,
) -> Bytes {
  (suite.aead)(key.to_owned()).seal(
    nonce=Bytes::make(suite.iv, 0),
    plain=b""[:],
    aad=body,
  )
}

///|
/// Whether a token's trailing tag matches `key`.
pub fn token_ok(
  key : BytesView,
  token : BytesView,
  suite~ : Suite = suite,
) -> Bool {
  guard token.length() > suite.tag else { return false }
  let cut = token.length() - suite.tag
  let want = token_tag(key, token[0:cut], suite~)
  let mut diff = 0
  for i = 0; i < suite.tag; i = i + 1 {
    diff = diff | (want[i].to_int() ^ token[cut + i].to_int())
  }
  diff == 0
}
