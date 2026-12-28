// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC client connection struct, constructor, TLS step pump, and parameter adoption.

///|
fn declared_paths(params : Bytes) -> UInt64 {
  match decode_opt(params[:]) {
    Some(block) =>
      match find(block[:], InitialMaxPathId) {
        Some(p) => p.as_int().unwrap_or(0UL)
        None => 0UL
      }
    None => 0UL
  }
}

///|
fn with_version_information(
  params : Bytes,
  chosen : UInt32,
  offered : ArrayView[UInt32],
) -> Bytes {
  match decode_opt(params[:]) {
    Some(block) => encode([..block, version_information(chosen, offered)])
    None => params
  }
}

///|
fn crypto_room(
  dcid : Bytes,
  scid : Bytes,
  token : Bytes,
  handshake : Bool,
) -> Int32 {
  let token_field = if handshake { 0 } else { 2 + token.length() }
  let header = 1 +
    4 +
    1 +
    dcid.length() +
    1 +
    scid.length() +
    token_field +
    2 +
    4 +
    16
  let frame = 1 + 8 + 2
  let room = min_datagram - header - frame
  if room < 64 {
    64
  } else {
    room
  }
}

///|
/// A client connection mid-handshake or active.
pub struct Client {
  priv config : @tls.Client
  priv declared : Bytes
  priv rand : (Int32) -> Bytes
  mut tls : @tls.Conn
  original_dcid : Bytes
  scid : Bytes
  mut dcid : Bytes
  mut server_scid : Bytes
  mut token : Bytes
  mut retry_scid : Bytes?
  mut retried : Bool
  mut versions : Array[UInt32]
  offered : Array[UInt32]
  mut version : UInt32
  mut sent_version : UInt32
  mut constants : @crypto.Version
  mut salt_dcid : Bytes
  mut negotiated : Bool
  mut initial_rx_other : @crypto.Keys?
  mut initial_tx : @crypto.Keys
  mut initial_rx : @crypto.Keys
  mut hs_tx : @crypto.Keys?
  mut hs_rx : @crypto.Keys?
  mut app_tx : @crypto.Keys?
  mut app_rx : @crypto.Keys?
  mut suite : @crypto.Suite
  core : Conn
  priv initial_out : Outbox
  priv handshake_out : Outbox
  mut app_crypto_at : UInt64
  mut initial_gone : Bool
  mut handshake_gone : Bool
  mut seen_server_cid : Bool
  sender : Sender
  streams : @stream.Streams
  events : Array[Event]
  datagrams : Array[Bytes]
  mut key_phase : Bool
  mut rx_phase : Bool
  mut app_tx_secret : Bytes
  mut app_rx_secret : Bytes
  mut phase_start : Int64
  mut confirmed : Bool
  mut next_uni : UInt64
  mut zero_rtt_tx : @crypto.Keys?
  mut zero_sent : Bool
  mut zero_rejected : Bool
  mut reset_token : Bytes?
  offered_ids : Array[(UInt64, Bytes, Bytes)]
  mut dcid_seq : UInt64
  reset_tokens : Array[Bytes]
  mut phase : Phase
  mut close_at : Int64
  mut close_frame : @frame.Frame?
  mut close_level : Level
  mut last_rx : Int64
  mut last_tx : Int64
  mut idle_timeout : Int64
  mut at : Int64
  cfg : Config
  priv probes : Array[Bytes]
  host : String
  sessions : @tls.Sessions?
  wall : Int64
  mut peer_params : Bytes
  priv paths : Paths
  priv lanes : Map[UInt64, Lane[Unit]]
  priv lane_out : Array[(UInt64, Bytes)]
  priv mut qlog : &@qlog.QlogSink
  priv mtu : @recovery.MtuSearcher
  priv mut peer_grease_bit : Bool
  priv mut preferred : Preferred?
}

///|
pub fn Client::set_qlog(self : Client, sink : &@qlog.QlogSink) -> Unit {
  self.qlog = sink
}

///|
pub fn Client::mtu(self : Client) -> @recovery.MtuSearcher {
  self.mtu
}

///|
pub fn Client::peer_greases_bit(self : Client) -> Bool {
  self.peer_grease_bit
}

///|
pub fn Client::preferred_address(self : Client) -> Preferred? {
  self.preferred
}

///|
pub fn Client::new(
  config : @tls.Client,
  server_name : String,
  params : Bytes,
  rand : (Int32) -> Bytes,
  dcid : Bytes,
  scid : Bytes,
  wall : Int64,
  cfg~ : Config = Config::default(),
  resumption? : Remembered,
) -> Client raise {
  let version = match cfg.versions {
    [first, ..] => first
    [] => @packet.version1
  }
  let constants = @crypto.Version::of(version).unwrap()
  let declared = params
  let params = with_version_information(declared, version, cfg.versions[:])
  let tls = @tls.Conn::quic_client(
    config,
    server_name,
    params~,
    rand~,
    now=wall,
  )
  let (tx, rx) = @crypto.initial(dcid[:], version=constants)
  let core = Conn::new(false)
  let (early_data, early_bidi, early_uni, early_datagram) = early_credit(
    cfg, resumption,
  )
  let sender = Sender::new(
    early_data,
    if early_bidi < early_uni {
      early_bidi
    } else {
      early_uni
    },
    cfg.max_datagram,
    cfg.max_ack_delay,
    cfg.granularity,
    cfg.max_frame,
  )
  sender.sched.on_params(data=early_data, bidi=early_bidi, uni=early_uni)
  sender.on_peer_datagram(early_datagram)
  let client : Client = {
    config,
    declared,
    rand,
    tls,
    original_dcid: dcid,
    scid,
    dcid,
    server_scid: b"",
    token: b"",
    retry_scid: None,
    retried: false,
    versions: [],
    offered: cfg.versions.copy(),
    version,
    sent_version: version,
    constants,
    salt_dcid: dcid,
    negotiated: false,
    initial_rx_other: None,
    initial_tx: tx,
    initial_rx: rx,
    hs_tx: None,
    hs_rx: None,
    app_tx: None,
    app_rx: None,
    suite: @crypto.suite,
    core,
    initial_out: Outbox::new(),
    handshake_out: Outbox::new(),
    app_crypto_at: 0UL,
    initial_gone: false,
    handshake_gone: false,
    seen_server_cid: false,
    sender,
    streams: @stream.Streams::new(
      cfg.initial_max_data,
      cfg.initial_max_stream_data,
      server=false,
      bidi=@stream.Quota::new(cfg.streams_bidi),
      uni=@stream.Quota::new(cfg.streams_uni),
    ),
    events: [],
    datagrams: [],
    key_phase: false,
    rx_phase: false,
    app_tx_secret: b"",
    app_rx_secret: b"",
    phase_start: 0L,
    confirmed: false,
    next_uni: 0UL,
    zero_rtt_tx: None,
    zero_sent: false,
    zero_rejected: false,
    reset_token: None,
    offered_ids: [],
    dcid_seq: 0UL,
    reset_tokens: [],
    phase: Active,
    close_at: 0L,
    close_frame: None,
    close_level: Level::Initial,
    last_rx: 0L,
    last_tx: 0L,
    idle_timeout: cfg.idle_timeout,
    at: 0L,
    cfg,
    probes: [],
    host: server_name,
    sessions: config.sessions,
    wall,
    peer_params: b"",
    paths: Paths::new(local_max=declared_paths(params)),
    lanes: Map([
      (
        0UL,
        Lane::new(
          0UL,
          (),
          core.space(Application),
          sender.recovery,
          cfg.max_datagram,
        ),
      ),
    ]),
    lane_out: [],
    qlog: @qlog.NoopQlog::new(),
    mtu: @recovery.MtuSearcher::new(
      base_mtu=cfg.max_datagram.to_int(),
      max_mtu=if cfg.max_datagram.to_int() > 1452 {
        cfg.max_datagram.to_int()
      } else {
        1452
      },
    ),
    peer_grease_bit: false,
    preferred: None,
  }
  match resumption {
    Some(session) => client.adopt_ticket(session)
    None => ()
  }
  client.absorb()
  client
}

///|
fn Client::absorb(self : Client) -> Unit {
  for step in self.tls.steps() {
    match step {
      Send(level, data) =>
        match level {
          Initial => self.initial_out.write(data)
          Handshake => self.handshake_out.write(data)
          Application => self.queue_app_crypto(data)
        }
      Early(secret~, suite~) =>
        self.zero_rtt_tx = Some(
          @crypto.zero_rtt(
            secret[:],
            suite=suite_of(suite),
            version=self.constants,
          ),
        )
      Keys(level, client~, server~) => {
        if self.tls.suite() is Some(s) {
          self.suite = suite_of(s)
        }
        let tx = @crypto.Keys::of(
          client[:],
          suite=self.suite,
          version=self.constants,
        )
        let rx = @crypto.Keys::of(
          server[:],
          suite=self.suite,
          version=self.constants,
        )
        match level {
          Handshake => {
            self.hs_tx = Some(tx)
            self.hs_rx = Some(rx)
          }
          Application => {
            self.app_tx = Some(tx)
            self.app_rx = Some(rx)
            self.app_tx_secret = client
            self.app_rx_secret = server
          }
          Initial => ()
        }
      }
    }
  }
  self.adopt_peer_params()
  self.settle_zero_rtt()
}

///|
fn Client::queue_app_crypto(self : Client, data : Bytes) -> Unit {
  let mut at = 0
  while at < data.length() {
    let end = if data.length() - at > app_crypto_chunk {
      at + app_crypto_chunk
    } else {
      data.length()
    }
    self.sender.queue_control(
      Crypto(offset=self.app_crypto_at, data=data[at:end].to_owned()),
    )
    self.app_crypto_at = self.app_crypto_at + (end - at).to_uint64()
    at = end
  }
}
