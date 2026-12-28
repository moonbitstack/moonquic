// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC server Endpoint[A]: connection table, Retry, Version Negotiation, and receive demux.

///|
pub struct Endpoint[A] {
  conns : Map[Bytes, Session[A]]
  cfg : Config
  priv tls : @tls.Server?
  priv rand : (Int32) -> Bytes
  priv issue : () -> Bytes
  priv aliases : Map[Bytes, Bytes]
  priv stateless : Array[(Bytes, A)]
  priv busy : Array[Session[A]]
  priv reset_key : Bytes
  priv token_key : Bytes
  priv address : (A) -> Bytes
}

///|
pub let cid_size : Int32 = 8

///|
pub fn[A] Endpoint::new(cfg : Config) -> Endpoint[A] {
  {
    conns: Map([]),
    cfg,
    tls: None,
    rand: n => Bytes::make(n, 0),
    issue: () => Bytes::make(cid_size, 0),
    aliases: Map([]),
    stateless: [],
    busy: [],
    reset_key: Bytes::make(32, 0),
    token_key: Bytes::make(16, 0),
    address: _ => b"",
  }
}

///|
pub fn[A] Endpoint::server(
  cfg : Config,
  tls : @tls.Server,
  rand~ : (Int32) -> Bytes,
  cid? : () -> Bytes,
  address? : (A) -> Bytes,
) -> Endpoint[A] {
  {
    conns: Map([]),
    cfg,
    tls: Some(tls),
    rand,
    issue: match cid {
      Some(f) => f
      None => () => rand(cid_size)
    },
    aliases: Map([]),
    stateless: [],
    busy: [],
    reset_key: rand(32),
    token_key: rand(16),
    address: match address {
      Some(f) => f
      None => _ => b""
    },
  }
}

///|
fn[A] Endpoint::find(self : Endpoint[A], cid : Bytes) -> Session[A]? {
  match self.conns.get(cid) {
    Some(c) => Some(c)
    None =>
      match self.aliases.get(cid) {
        Some(own) => self.conns.get(own)
        None => None
      }
  }
}

///|
fn[A] Endpoint::open(
  self : Endpoint[A],
  h : @packet.Long,
  from : A,
  size : Int32,
  now : Int64,
  wall : Int64?,
  original~ : Bytes,
  retry~ : Bytes?,
) -> Session[A]? {
  match self.tls {
    None => {
      let c = Session::new(
        from,
        h.dcid,
        h.scid,
        self.cfg,
        now,
        version=h.version,
      )
      self.conns[h.dcid] = c
      Some(c)
    }
    Some(config) => {
      guard size >= min_datagram else { return None }
      let cid = match retry {
        Some(named) => named
        None => self.fresh_cid()
      }
      let pending : Pending = {
        config,
        rand: self.rand,
        wall,
        base: declared_base(
          self.cfg,
          original,
          cid,
          reset_token(self.reset_key, cid),
          retry~,
        ),
      }
      let deferred : Pending? = Some(pending)
      let c = Session::new(
        from,
        cid,
        h.scid,
        self.cfg,
        now,
        original~,
        initial=h.dcid,
        pending?=deferred,
        version=h.version,
      )
      self.conns[cid] = c
      self.aliases[original] = cid
      Some(c)
    }
  }
}

///|
fn[A] Endpoint::retry_client(
  self : Endpoint[A],
  h : @packet.Long,
  from : A,
  now : Int64,
) -> Unit {
  guard self.tls is Some(_) else { return }
  let scid = self.fresh_cid()
  let out : @packet.Long = {
    packet_type: @packet.Kind::Retry,
    type_specific: 0,
    version: h.version,
    dcid: h.scid,
    scid,
  }
  let token = issue_token(self.token_key, (self.address)(from), h.dcid, now)
  let body = Buffer()
  body.write_bytesview(@packet.encode_long(out))
  body.write_bytesview(token)
  let tag = @crypto.retry_tag(
    body.to_bytes()[:],
    h.dcid[:],
    version=@crypto.Version::of(h.version).unwrap(),
  )
  self.stateless.push((@packet.retry(out, token~, tag~), from))
}

///|
fn[A] Endpoint::fresh_cid(self : Endpoint[A]) -> Bytes {
  for _ in 0..<16 {
    let cid = (self.issue)()
    if cid.length() == cid_size &&
      !self.conns.contains(cid) &&
      !self.aliases.contains(cid) {
      return cid
    }
  }
  abort("the connection id source keeps giving ids that cannot be used")
}

///|
pub fn[A] Endpoint::count(self : Endpoint[A]) -> Int32 {
  self.conns.length()
}

///|
pub fn[A] Endpoint::conn_ids(self : Endpoint[A]) -> Array[Bytes] {
  self.conns.keys().collect()
}

///|
pub fn[A] Endpoint::conn(self : Endpoint[A], cid : Bytes) -> Session[A]? {
  self.conns.get(cid)
}

///|
pub fn[A : Eq] Endpoint::recv(
  self : Endpoint[A],
  datagram : Bytes,
  from : A,
  now : Int64,
  wall? : Int64,
) -> Unit raise {
  guard datagram.length() > 0 else { return }
  let conn = match @packet.read_long(datagram[:]) {
    Some((h, at)) => {
      if h.version == 0U {
        return
      }
      match self.find(h.dcid) {
        Some(c) => {
          if h.version != c.version &&
            !(h.version == c.first_version && !c.confirmed) {
            return
          }
          c
        }
        None => {
          guard h.packet_type is @packet.Kind::Initial else { return }
          if @crypto.Version::of(h.version) is None ||
            !self.cfg.versions.contains(h.version) {
            return self.negotiate(h, from, datagram.length())
          }
          let token = match @packet.read_tail(h, datagram[:], at) {
            Some(tail) => tail.token
            None => b""
          }
          let original = match
            read_token(self.token_key, token, now, (self.address)(from)) {
            Some(t) => t.odcid
            None =>
              if self.cfg.retry {
                return self.retry_client(h, from, now)
              } else {
                h.dcid
              }
          }
          let retry = if self.cfg.retry { Some(h.dcid) } else { None }
          guard self.open(
              h,
              from,
              datagram.length(),
              now,
              wall,
              original~,
              retry~,
            )
            is Some(c) else {
            return
          }
          c
        }
      }
    }
    None =>
      match self.lookup_short(datagram) {
        Some(c) => c
        None => return self.reset_unknown(datagram, from)
      }
  }
  conn.on_datagram(datagram, from, (self.rand)(8), now)
  self.supply_ids(conn)
  self.note(conn)
}
