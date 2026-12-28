// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Transport parameter identifiers and wire codec (RFC 9000 §18.2, RFC 9368 §3).

///|
#derive(Eq, Debug)
pub(all) enum Kind {
  OriginalDcid
  MaxIdleTimeout
  StatelessResetToken
  MaxUdpPayload
  MaxData
  MaxStreamDataBidiLocal
  MaxStreamDataBidiRemote
  MaxStreamDataUni
  MaxStreamsBidi
  MaxStreamsUni
  AckDelayExponent
  MaxAckDelay
  DisableActiveMigration
  PreferredAddress
  ActiveConnectionIdLimit
  InitialScid
  RetryScid
  MaxDatagramFrameSize
  InitialMaxPathId
  VersionInformation
  Other(UInt64)
}

///|
pub fn Kind::code(self : Kind) -> UInt64 {
  match self {
    OriginalDcid => 0x00
    MaxIdleTimeout => 0x01
    StatelessResetToken => 0x02
    MaxUdpPayload => 0x03
    MaxData => 0x04
    MaxStreamDataBidiLocal => 0x05
    MaxStreamDataBidiRemote => 0x06
    MaxStreamDataUni => 0x07
    MaxStreamsBidi => 0x08
    MaxStreamsUni => 0x09
    AckDelayExponent => 0x0a
    MaxAckDelay => 0x0b
    DisableActiveMigration => 0x0c
    PreferredAddress => 0x0d
    ActiveConnectionIdLimit => 0x0e
    InitialScid => 0x0f
    RetryScid => 0x10
    MaxDatagramFrameSize => 0x20
    InitialMaxPathId => 0x3e
    VersionInformation => 0x11
    Other(code) => code
  }
}

///|
pub fn Kind::of(code : UInt64) -> Kind {
  match code {
    0x00 => OriginalDcid
    0x01 => MaxIdleTimeout
    0x02 => StatelessResetToken
    0x03 => MaxUdpPayload
    0x04 => MaxData
    0x05 => MaxStreamDataBidiLocal
    0x06 => MaxStreamDataBidiRemote
    0x07 => MaxStreamDataUni
    0x08 => MaxStreamsBidi
    0x09 => MaxStreamsUni
    0x0a => AckDelayExponent
    0x0b => MaxAckDelay
    0x0c => DisableActiveMigration
    0x0d => PreferredAddress
    0x0e => ActiveConnectionIdLimit
    0x0f => InitialScid
    0x10 => RetryScid
    0x20 => MaxDatagramFrameSize
    0x3e => InitialMaxPathId
    0x11 => VersionInformation
    _ => Other(code)
  }
}

///|
pub fn version_information(
  chosen : UInt32,
  available : ArrayView[UInt32],
) -> Param {
  let buf = Buffer()
  @fixed.write_u32(buf, chosen)
  for version in available {
    @fixed.write_u32(buf, version)
  }
  { kind: VersionInformation, value: buf.to_bytes(), }
}

///|
pub fn read_version_information(value : BytesView) -> (UInt32, Array[UInt32])? {
  if value.length() < 4 || value.length() % 4 != 0 {
    return None
  }
  let versions : Array[UInt32] = []
  for at = 0; at < value.length(); at = at + 4 {
    guard @fixed.read_u32(value, at~) is Some(version) else { break }
    if version == 0U {
      return None
    }
    versions.push(version)
  }
  let chosen = versions.remove(0)
  Some((chosen, versions))
}

///|
pub fn Kind::server_only(self : Kind) -> Bool {
  match self {
    OriginalDcid | PreferredAddress | RetryScid | StatelessResetToken => true
    _ => false
  }
}

///|
#derive(Eq, Debug)
pub(all) struct Param {
  kind : Kind
  value : Bytes
}

///|
pub fn Param::int(kind : Kind, value : UInt64) -> Param {
  { kind, value: @quic.encode(value), }
}

///|
pub fn Param::flag(kind : Kind) -> Param {
  { kind, value: b"", }
}

///|
pub fn Param::as_int(self : Param) -> UInt64? {
  guard @quic.decode(self.value[:]) is Some((v, n)) else { return None }
  if n == self.value.length() {
    Some(v)
  } else {
    None
  }
}

///|
pub fn encode(params : ArrayView[Param]) -> Bytes {
  let buf = Buffer()
  for p in params {
    buf.write_bytesview(@quic.encode(p.kind.code())[:])
    buf.write_bytesview(@quic.encode(p.value.length().to_uint64())[:])
    buf.write_bytesview(p.value[:])
  }
  buf.to_bytes()
}

///|
#derive(Eq)
pub(all) suberror Refused {
  Malformed(String)
}

///|
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Malformed(m) => logger.write_string("Malformed(" + m + ")")
  }
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(_self) {
  @moonward.ErrorClass::Refused
}

///|
pub extend Refused with Show::{to_string, output}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
fn decode_opt(b : BytesView) -> Array[Param]? {
  let out : Array[Param] = []
  let mut at = 0
  while at < b.length() {
    guard @quic.decode(b[at:]) is Some((code, used)) else { return None }
    at = at + used
    guard @quic.decode(b[at:]) is Some((length, used)) else { return None }
    at = at + used
    let n = length.to_int()
    if n < 0 || b.length() < at + n {
      return None
    }
    out.push({ kind: Kind::of(code), value: b[at:at + n].to_owned(), })
    at = at + n
  }
  Some(out)
}

///|
pub fn decode(b : BytesView) -> Array[Param] raise Refused {
  match decode_opt(b) {
    Some(params) => params
    None => raise Malformed("truncated transport parameter")
  }
}

///|
pub fn find(params : ArrayView[Param], kind : Kind) -> Param? {
  for p in params {
    if p.kind == kind {
      return Some(p)
    }
  }
  None
}

///|
pub extend Kind with Debug::{to_repr}

///|
pub extend Kind with Eq::{not_equal, equal}

///|
pub extend Param with Debug::{to_repr}

///|
pub extend Param with Eq::{not_equal, equal}
