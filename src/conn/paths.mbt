// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Multipath state table (draft-ietf-quic-multipath §3, §4).

///|
/// The largest path id a peer may name (fits in low 32 bits of nonce).
pub let max_path_id : UInt64 = 0xffff_ffffUL

///|
/// One path's connection-ID and validation state.
pub(all) struct PathState {
  id : UInt64
  mut dcid : Bytes
  mut lcid : Bytes
  mut validated : Bool
  mut challenge : Bytes
  mut available : Bool
  mut peer_seq : UInt64
  mut heard : UInt64
  mut sent : UInt64
  mut abandoned : Bool
}

///|
/// The paths of one connection, path 0 being the handshake path.
pub struct Paths {
  paths : Map[UInt64, PathState]
  mut peer_max : UInt64
  local_max : UInt64
}

///|
pub fn Paths::new(local_max~ : UInt64 = 0UL) -> Paths {
  let zero : PathState = {
    id: 0UL,
    dcid: b"",
    lcid: b"",
    validated: true,
    challenge: b"",
    available: true,
    peer_seq: 0UL,
    heard: 0UL,
    sent: 0UL,
    abandoned: false,
  }
  { paths: Map([(0UL, zero)]), peer_max: 0UL, local_max, }
}

///|
pub fn Paths::get(self : Paths, id : UInt64) -> PathState? {
  self.paths.get(id)
}

///|
pub fn Paths::count(self : Paths) -> Int32 {
  self.paths.length()
}

///|
pub fn Paths::ids(self : Paths) -> Array[UInt64] {
  self.paths.keys().collect()
}

///|
pub fn Paths::local_max(self : Paths) -> UInt64 {
  self.local_max
}

///|
pub fn Paths::peer_max(self : Paths) -> UInt64 {
  self.peer_max
}

///|
pub fn Paths::allowed(self : Paths, id : UInt64) -> Bool {
  id <= self.local_max
}

///|
pub fn Paths::bind(self : Paths, id : UInt64, dcid : Bytes) -> Unit {
  match self.paths.get(id) {
    Some(path) => {
      path.dcid = dcid
      path.validated = false
    }
    None =>
      self.paths[id] = {
        id,
        dcid,
        lcid: b"",
        validated: false,
        challenge: b"",
        available: true,
        peer_seq: 0UL,
        heard: 0UL,
        sent: 0UL,
        abandoned: false,
      }
  }
}

///|
pub fn Paths::free(self : Paths) -> UInt64? {
  let mut id = 1UL
  while id <= self.peer_max {
    match self.paths.get(id) {
      Some(path) =>
        if !path.abandoned {
          id = id + 1UL
          continue
        }
      None => return Some(id)
    }
    id = id + 1UL
  }
  None
}

///|
pub fn Paths::on_max_path_id(self : Paths, max : UInt64) -> Unit {
  if max > self.peer_max {
    self.peer_max = max
  }
}

///|
pub fn Paths::on_status(
  self : Paths,
  id : UInt64,
  seq : UInt64,
  available : Bool,
) -> Bool {
  guard self.paths.get(id) is Some(path) else { return false }
  if seq <= path.heard && path.heard > 0UL {
    return false
  }
  path.heard = seq
  path.available = available
  true
}

///|
pub fn Paths::abandon(self : Paths, id : UInt64) -> Bool {
  guard id != 0UL else { return false }
  match self.paths.get(id) {
    Some(path) => {
      path.abandoned = true
      path.available = false
      true
    }
    None => false
  }
}

///|
pub fn Paths::next_status(self : Paths, id : UInt64) -> UInt64? {
  guard self.paths.get(id) is Some(path) else { return None }
  path.sent = path.sent + 1UL
  Some(path.sent)
}

///|
pub fn Paths::validated(self : Paths, id : UInt64) -> Bool {
  match self.paths.get(id) {
    Some(path) => path.validated
    None => false
  }
}

///|
pub fn Paths::on_validated(self : Paths, id : UInt64) -> Unit {
  if self.paths.get(id) is Some(path) {
    path.validated = true
  }
}

///|
pub fn Paths::path_of(self : Paths, cid : Bytes) -> UInt64 {
  for id in self.paths.keys().collect() {
    guard self.paths.get(id) is Some(path) else { continue }
    if path.lcid == cid && cid.length() > 0 {
      return id
    }
  }
  0UL
}

///|
pub fn Paths::bind_local(self : Paths, id : UInt64, cid : Bytes) -> Bool {
  match self.paths.get(id) {
    Some(path) => {
      path.lcid = cid
      true
    }
    None => false
  }
}

///|
pub fn Paths::local_cid(self : Paths, id : UInt64) -> Bytes {
  match self.paths.get(id) {
    Some(path) => path.lcid
    None => b""
  }
}

///|
pub fn Paths::peer_cid(self : Paths, id : UInt64) -> Bytes {
  match self.paths.get(id) {
    Some(path) => path.dcid
    None => b""
  }
}

///|
pub fn Paths::openable(self : Paths, id : UInt64) -> Bool {
  id > 0UL && id <= self.peer_max && id <= self.local_max
}

///|
pub fn Paths::start(self : Paths, id : UInt64, nonce : Bytes) -> Bytes {
  match self.paths.get(id) {
    Some(path) => {
      path.challenge = nonce
      path.validated = false
    }
    None => ()
  }
  nonce
}

///|
pub fn Paths::prove(self : Paths, id : UInt64, data : Bytes) -> Bool {
  guard self.paths.get(id) is Some(path) else { return false }
  if path.challenge.length() == 0 || data.length() != path.challenge.length() {
    return false
  }
  let mut diff = 0
  for i = 0; i < data.length(); i = i + 1 {
    diff = diff | (data[i].to_int() ^ path.challenge[i].to_int())
  }
  if diff == 0 {
    path.validated = true
    path.challenge = b""
    true
  } else {
    false
  }
}

///|
pub fn Paths::on_peer_cid(
  self : Paths,
  id : UInt64,
  seq : UInt64,
  cid : Bytes,
) -> Bool {
  guard cid.length() > 0 && id <= self.peer_max && id <= self.local_max else {
    return false
  }
  let path = match self.paths.get(id) {
    Some(path) => path
    None => {
      let path : PathState = {
        id,
        dcid: b"",
        lcid: b"",
        validated: false,
        challenge: b"",
        available: true,
        peer_seq: 0UL,
        heard: 0UL,
        sent: 0UL,
        abandoned: false,
      }
      self.paths[id] = path
      path
    }
  }
  if seq < path.peer_seq {
    return false
  }
  path.peer_seq = seq
  path.dcid = cid
  true
}

///|
pub fn Paths::retire_peer_cid(self : Paths, id : UInt64, seq : UInt64) -> Bool {
  guard self.paths.get(id) is Some(path) else { return false }
  path.peer_seq = if seq + 1UL > path.peer_seq {
    seq + 1UL
  } else {
    path.peer_seq
  }
  true
}

///|
pub fn Paths::open(self : Paths) -> Array[UInt64] {
  self.paths.iter().filter(e => !e.1.abandoned).map(e => e.0).collect()
}
