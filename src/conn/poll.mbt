// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Server Endpoint[A] outbound polling, ID supply, stateless reset, multipath, and timers.

///|
fn[A] Endpoint::supply_ids(self : Endpoint[A], conn : Session[A]) -> Unit {
  guard self.tls is Some(_) else { return }
  for cid in conn.ids.take_retired() {
    self.aliases.remove(cid)
  }
  while conn.owes_id() {
    let cid = self.fresh_cid()
    self.aliases[cid] = conn.cid
    conn.issue_id(cid, reset_token(self.reset_key, cid))
  }
}

///|
fn[A] Endpoint::reset_unknown(
  self : Endpoint[A],
  datagram : Bytes,
  from : A,
) -> Unit {
  guard datagram.length() >= 21 && self.reset_key.length() >= 16 else { return }
  guard (datagram[0].to_int() & 0x80) == 0 else { return }
  guard datagram.length() >= 1 + cid_size else { return }
  let cid = datagram[1:1 + cid_size].to_owned()
  let token = reset_token(self.reset_key, cid)
  self.stateless.push((stateless_reset(token, self.rand), from))
}

///|
fn[A] Endpoint::negotiate(
  self : Endpoint[A],
  h : @packet.Long,
  from : A,
  size : Int32,
) -> Unit {
  guard size >= min_datagram && h.version != 0U else { return }
  self.stateless.push(
    (@packet.versions(dcid=h.scid, scid=h.dcid, self.cfg.versions[:]), from),
  )
}

///|
fn[A] Endpoint::note(self : Endpoint[A], conn : Session[A]) -> Unit {
  if conn.events.length() > 0 &&
    !self.busy.iter().any(c => physical_equal(c, conn)) {
    self.busy.push(conn)
  }
}

///|
pub fn[A] Endpoint::take_busy(self : Endpoint[A]) -> Array[Session[A]] {
  let out = self.busy.copy()
  self.busy.clear()
  out
}

///|
fn[A] Endpoint::lookup_short(
  self : Endpoint[A],
  datagram : Bytes,
) -> Session[A]? {
  if self.tls is Some(_) {
    guard datagram.length() >= 1 + cid_size else { return None }
    return self.find(datagram[1:1 + cid_size].to_owned())
  }
  for cid in self.conns.keys().collect() {
    let n = cid.length()
    if datagram.length() >= 1 + n && datagram[1:1 + n].to_owned() == cid {
      return self.conns.get(cid)
    }
  }
  None
}

///|
pub fn[A] Endpoint::poll_out(
  self : Endpoint[A],
  now : Int64,
) -> (Bytes, A)? raise {
  if self.stateless.length() > 0 {
    return Some(self.stateless.remove(0))
  }
  for cid in self.conns.keys().collect() {
    guard self.conns.get(cid) is Some(conn) else { continue }
    if conn.probes.length() > 0 {
      return Some(conn.probes.remove(0))
    }
    match conn.poll_lane(now) {
      Some(datagram) => return Some(datagram)
      None => ()
    }
    match conn.next_datagram(now) {
      Some(datagram) => return Some((datagram, conn.peer))
      None => ()
    }
  }
  None
}

///|
pub fn[A] Endpoint::add_path(
  self : Endpoint[A],
  cid : Bytes,
  path : UInt64,
  peer : A,
  dcid : Bytes,
  now : Int64,
  nonce~ : Bytes,
) -> Bool {
  let conn = match self.find(cid) {
    Some(conn) => conn
    None => return false
  }
  let lcid = self.fresh_cid()
  guard conn.add_path(
    path,
    peer,
    dcid,
    lcid,
    now,
    nonce~,
    token=reset_token(self.reset_key, lcid),
  ) else {
    return false
  }
  self.aliases[lcid] = conn.cid
  true
}

///|
pub fn[A] Endpoint::close(
  self : Endpoint[A],
  cid : Bytes,
  error_code : UInt64,
  reason : Bytes,
  now : Int64,
) -> Unit {
  match self.conns.get(cid) {
    Some(conn) => {
      conn.close(error_code, reason, now)
      self.note(conn)
    }
    None => ()
  }
}

///|
pub fn[A] Endpoint::tick(self : Endpoint[A], now : Int64) -> Unit {
  let expired : Array[Bytes] = []
  for cid in self.conns.keys().collect() {
    guard self.conns.get(cid) is Some(conn) else { continue }
    match conn.phase {
      Active =>
        if conn.idle_timeout > 0L && now - conn.last_rx >= conn.idle_timeout {
          conn.events.push(Closed(0UL))
          self.note(conn)
          expired.push(cid)
        } else {
          let _ = conn.sender.on_pto_timeout(now)
          conn.tick_lanes(now)
          conn.tick_path(now)
          let pto = conn.sender.recovery.pto()
          conn.initial_out.tick(now, pto)
          conn.handshake_out.tick(now, pto)
        }
      Closing | Draining => if now >= conn.close_at { expired.push(cid) }
    }
  }
  for cid in expired {
    self.conns.remove(cid)
  }
  if expired.length() > 0 {
    let dead = self.aliases
      .iter()
      .filter(a => !self.conns.contains(a.1))
      .map(a => a.0)
      .collect()
    for id in dead {
      self.aliases.remove(id)
    }
  }
}
