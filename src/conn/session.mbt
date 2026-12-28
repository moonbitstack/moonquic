// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC server session lifecycle, configuration, and send API (RFC 9000 §5.2, §8.1, §10).

///|
#derive(Eq, Debug)
pub(all) enum Phase {
  Active
  Closing
  Draining
}

///|
pub let min_datagram : Int32 = 1200

///|
pub let amplification : Int64 = 3L

///|
pub(all) struct Config {
  versions : Array[UInt32]
  idle_timeout : Int64
  close_period : Int64
  max_datagram : Int64
  max_ack_delay : Int64
  granularity : Int64
  initial_max_data : UInt64
  initial_max_stream_data : UInt64
  max_frame : UInt64
  streams_bidi : UInt64
  streams_uni : UInt64
  max_datagram_frame_size : UInt64
  connection_ids : UInt64
  zero_rtt_data : UInt64
  zero_rtt_stream_data : UInt64
  retry : Bool
  max_path_id : UInt64
}

///|
let crypto_buffer_exceeded : UInt64 = 0x0dUL

///|
let transport_parameter_error : UInt64 = 0x08UL

///|
let version_negotiation_error : UInt64 = 0x11UL

///|
let protocol_violation : UInt64 = 0x0aUL

///|
let frame_encoding_error : UInt64 = 0x07UL

///|
let stream_limit_error : UInt64 = 0x04UL

///|
let stream_state_error : UInt64 = 0x05UL

///|
let application_error : UInt64 = 0x0cUL

///|
let crypto_error : UInt64 = 0x0100UL

///|
fn stream_error(e : @stream.Refused) -> UInt64 {
  match e {
    Exceeded(..) => 0x03UL
    Conflict(_) => 0x06UL
    Illegal(_) => 0x0aUL
  }
}

///|
pub fn Config::default() -> Config {
  {
    versions: [@packet.version1, @packet.version2],
    idle_timeout: 30_000_000L,
    close_period: 3_000_000L,
    max_datagram: 1200L,
    max_ack_delay: 25_000L,
    granularity: 1_000L,
    initial_max_data: 1_048_576UL,
    initial_max_stream_data: 1_048_576UL,
    max_frame: 1024UL,
    streams_bidi: 100UL,
    streams_uni: 100UL,
    max_datagram_frame_size: 0UL,
    connection_ids: 4UL,
    zero_rtt_data: 0UL,
    zero_rtt_stream_data: 0UL,
    retry: false,
    max_path_id: 0UL,
  }
}

///|
pub fn idle_timeout(ours : Int64, theirs : Int64) -> Int64 {
  if ours <= 0L {
    theirs
  } else if theirs <= 0L {
    ours
  } else if ours < theirs {
    ours
  } else {
    theirs
  }
}

///|
fn pad(payload : Bytes, build : (Bytes) -> Bytes, min : Int32) -> Bytes {
  let mut body = payload
  let mut datagram = build(body)
  while datagram.length() < min {
    body = @packet.pad(body, body.length() + min - datagram.length())
    datagram = build(body)
  }
  datagram
}

///|
pub struct Session[A] {
  mut peer : A
  cid : Bytes
  mut peer_cid : Bytes
  mut version : UInt32
  first_version : UInt32
  mut constants : @crypto.Version
  mut initial_rx_other : @crypto.Keys?
  priv mut pending : Pending?
  priv first_flight : Buffer
  core : Server
  sender : Sender
  cfg : Config
  out : Array[Bytes]
  received : Array[(Level, @frame.Frame)]
  mut rx : Int64
  mut tx : Int64
  mut packets : Int32
  mut validated : Bool
  mut last_rx : Int64
  mut idle_timeout : Int64
  mut phase : Phase
  mut close_at : Int64
  mut close_frame : @frame.Frame?
  mut close_level : Level
  mut hs_rx : @crypto.Keys?
  mut hs_rx_secret : Bytes
  mut hs_tx : @crypto.Keys?
  mut app_rx : @crypto.Keys?
  mut app_tx : @crypto.Keys?
  priv mut tls : @tls.Conn?
  streams : @stream.Streams
  priv events : Array[Event]
  priv datagrams : Array[Bytes]
  priv initial_out : Outbox
  priv handshake_out : Outbox
  priv mut app_crypto_at : UInt64
  priv mut suite : @crypto.Suite
  priv mut app_rx_secret : Bytes
  priv mut app_tx_secret : Bytes
  priv mut key_phase : Bool
  priv mut initial_gone : Bool
  priv mut handshake_gone : Bool
  priv mut confirmed : Bool
  priv mut next_uni : UInt64
  path : Path
  mut zero_rtt_rx : @crypto.Keys?
  priv mut moved : Moved[A]?
  priv probes : Array[(Bytes, A)]
  priv ids : Ids
  priv paths : Paths
  priv lanes : Map[UInt64, Lane[A]]
  priv lane_out : Array[(Bytes, A)]
  priv mut qlog : &@qlog.QlogSink
  priv mtu : @recovery.MtuSearcher
  priv key_usage : @crypto.Usage
  priv mut peer_grease_bit : Bool
  priv mut preferred : Preferred?
}

///|
pub fn[A] Session::path_validated(self : Session[A]) -> Bool {
  self.path.validated()
}

///|
pub fn[A] Session::set_qlog(self : Session[A], sink : &@qlog.QlogSink) -> Unit {
  self.qlog = sink
}

///|
pub fn[A] Session::mtu(self : Session[A]) -> @recovery.MtuSearcher {
  self.mtu
}

///|
pub fn[A] Session::peer_greases_bit(self : Session[A]) -> Bool {
  self.peer_grease_bit
}

///|
pub fn[A] Session::preferred_address(self : Session[A]) -> Preferred? {
  self.preferred
}

///|
fn[A] Session::new(
  peer : A,
  cid : Bytes,
  peer_cid : Bytes,
  cfg : Config,
  now : Int64,
  original~ : Bytes = cid,
  initial? : Bytes,
  tls? : @tls.Conn,
  pending? : Pending,
  version~ : UInt32 = @packet.version1,
) -> Session[A] {
  let core = Server::new(
    match initial {
      Some(id) => id
      None => original
    },
    version~,
  )
  let sender = Sender::new(
    cfg.initial_max_data,
    cfg.initial_max_stream_data,
    cfg.max_datagram,
    cfg.max_ack_delay,
    cfg.granularity,
    cfg.max_frame,
  )
  {
    peer,
    cid,
    peer_cid,
    version,
    first_version: version,
    constants: @crypto.Version::of(version).unwrap(),
    initial_rx_other: None,
    pending,
    first_flight: Buffer(),
    core,
    sender,
    cfg,
    out: [],
    received: [],
    rx: 0L,
    tx: 0L,
    packets: 0,
    validated: false,
    last_rx: now,
    idle_timeout: cfg.idle_timeout,
    phase: Active,
    close_at: 0L,
    close_frame: None,
    close_level: Level::Initial,
    hs_rx: None,
    hs_rx_secret: b"",
    hs_tx: None,
    app_rx: None,
    app_tx: None,
    tls,
    streams: @stream.Streams::new(
      cfg.initial_max_data,
      cfg.initial_max_stream_data,
      server=true,
      bidi=@stream.Quota::new(cfg.streams_bidi),
      uni=@stream.Quota::new(cfg.streams_uni),
    ),
    events: [],
    datagrams: [],
    initial_out: Outbox::new(),
    handshake_out: Outbox::new(),
    app_crypto_at: 0UL,
    suite: @crypto.suite,
    app_rx_secret: b"",
    app_tx_secret: b"",
    key_phase: false,
    initial_gone: false,
    handshake_gone: false,
    confirmed: false,
    next_uni: 0UL,
    path: Path::new(),
    moved: None,
    probes: [],
    ids: Ids::new(),
    paths: Paths::new(local_max=cfg.max_path_id),
    lanes: Map([
      (
        0UL,
        Lane::new(
          0UL,
          peer,
          core.conn.space(Application),
          sender.recovery,
          cfg.max_datagram,
        ),
      ),
    ]),
    lane_out: [],
    zero_rtt_rx: None,
    qlog: @qlog.NoopQlog::new(),
    mtu: @recovery.MtuSearcher::new(
      base_mtu=cfg.max_datagram.to_int(),
      max_mtu=if cfg.max_datagram.to_int() > 1452 {
        cfg.max_datagram.to_int()
      } else {
        1452
      },
    ),
    key_usage: @crypto.Usage::new(),
    peer_grease_bit: false,
    preferred: None,
  }
}

///|
pub fn[A] Session::paths(self : Session[A]) -> Paths {
  self.paths
}

///|
pub fn[A] Session::peer(self : Session[A]) -> A {
  self.peer
}

///|
pub fn[A] Session::cid(self : Session[A]) -> Bytes {
  self.cid
}

///|
pub fn[A] Session::negotiated_version(self : Session[A]) -> UInt32 {
  self.version
}

///|
pub fn[A] Session::phase(self : Session[A]) -> Phase {
  self.phase
}

///|
pub fn[A] Session::core(self : Session[A]) -> Server {
  self.core
}

///|
pub fn[A] Session::rx_bytes(self : Session[A]) -> Int64 {
  self.rx
}

///|
pub fn[A] Session::tx_bytes(self : Session[A]) -> Int64 {
  self.tx
}

///|
pub fn[A] Session::packets_received(self : Session[A]) -> Int32 {
  self.packets
}

///|
pub fn[A] Session::validated(self : Session[A]) -> Bool {
  self.validated
}

///|
pub fn[A] Session::idle_timeout(self : Session[A]) -> Int64 {
  self.idle_timeout
}

///|
pub fn[A] Session::pending(self : Session[A]) -> Int32 {
  self.out.length()
}

///|
pub fn[A] Session::largest_acked(self : Session[A], level : Level) -> Int64? {
  self.core.conn.space(level).largest_acked()
}

///|
pub fn[A] Session::can_send(self : Session[A], n : Int32) -> Bool {
  self.validated || self.tx + n.to_int64() <= amplification * self.rx
}

///|
pub extend Phase with Debug::{to_repr}

///|
pub extend Phase with Eq::{not_equal, equal}
