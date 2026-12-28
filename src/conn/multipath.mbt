// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Multipath packet scheduling (draft-ietf-quic-multipath) and Session lane wiring.

///|
/// Snapshot of a candidate path presented to a `MultipathScheduler`.
#derive(Eq, Debug)
pub(all) struct PathMetric {
  path_id : UInt64
  rtt_us : Int64
  available : Bool
  validated : Bool
  can_send : Bool
}

///|
/// Open pluggable multipath path-selection strategy.
pub(open) trait MultipathScheduler {
  fn pick(Self, ArrayView[PathMetric]) -> Array[UInt64]
}

///|
/// Selects the single validated available path with the lowest RTT.
pub(all) struct MinRtt {}

///|
pub fn MinRtt::new() -> MinRtt {
  MinRtt::{ }
}

///|
pub impl MultipathScheduler for MinRtt with fn pick(_self, paths) {
  let mut best_id : UInt64? = None
  let mut best_rtt : Int64 = 1L << 60
  for p in paths {
    if p.available && p.validated && p.can_send && p.rtt_us < best_rtt {
      best_rtt = p.rtt_us
      best_id = Some(p.path_id)
    }
  }
  match best_id {
    Some(id) => [id]
    None => []
  }
}

///|
/// Cycles evenly across all validated, available, sendable paths.
pub struct RoundRobin {
  mut cursor : Int32
}

///|
pub fn RoundRobin::new() -> RoundRobin {
  { cursor: 0, }
}

///|
pub impl MultipathScheduler for RoundRobin with fn pick(self, paths) {
  let ready : Array[UInt64] = []
  for p in paths {
    if p.available && p.validated && p.can_send {
      ready.push(p.path_id)
    }
  }
  if ready.length() == 0 {
    return []
  }
  let chosen = ready[self.cursor % ready.length()]
  self.cursor = (self.cursor + 1) % ready.length()
  [chosen]
}

///|
/// Low-latency redundant scheduler: duplicates across every validated available path.
pub(all) struct Redundant {}

///|
pub fn Redundant::new() -> Redundant {
  Redundant::{ }
}

///|
pub impl MultipathScheduler for Redundant with fn pick(_self, paths) {
  let out : Array[UInt64] = []
  for p in paths {
    if p.available && p.validated && p.can_send {
      out.push(p.path_id)
    }
  }
  out
}

///|
fn[A] Session::lane(self : Session[A], path : UInt64) -> Lane[A] {
  match self.lanes.get(path) {
    Some(lane) => lane
    None => {
      let lane = Lane::new(
        path,
        self.peer,
        self.core.conn.space_on(path, Level::Application),
        @recovery.State::new(
          policy=@recovery.Policy::new(
            datagram=self.cfg.max_datagram,
            ack_delay=self.cfg.max_ack_delay,
            granularity=self.cfg.granularity,
          ),
        ),
        self.cfg.max_datagram,
      )
      self.lanes[path] = lane
      lane
    }
  }
}

///|
pub fn[A] Session::path_lane(self : Session[A], path : UInt64) -> Lane[A]? {
  self.lanes.get(path)
}

///|
pub fn[A] Session::add_path(
  self : Session[A],
  path : UInt64,
  peer : A,
  dcid : Bytes,
  lcid : Bytes,
  now : Int64,
  nonce~ : Bytes,
  token~ : Bytes,
) -> Bool {
  guard self.phase == Active && self.handshake_done() else { return false }
  guard self.paths.openable(path) else { return false }
  guard dcid.length() > 0 && lcid.length() > 0 && nonce.length() == 8 else {
    return false
  }
  self.paths.bind(path, dcid)
  ignore(self.paths.bind_local(path, lcid))
  ignore(self.paths.start(path, nonce))
  self.lane(path).rebind(peer)
  self.sender.queue_control(
    PathNewConnectionId(
      path_id=path,
      seq=0UL,
      retire_prior_to=0UL,
      conn_id=lcid,
      reset_token=token,
    ),
  )
  self.send_on(path, [PathChallenge(nonce)], now)
}

///|
pub fn[A] Session::send_on(
  self : Session[A],
  path : UInt64,
  frames : Array[@frame.Frame],
  now : Int64,
) -> Bool {
  guard self.app_tx is Some(keys) else { return false }
  guard frames.length() > 0 else { return false }
  if path == 0UL {
    self.send(Level::Application, frames)
    return true
  }
  let lane = self.lane(path)
  let payload = @packet.payload(frames)
  let size = (payload.length() + keys.suite.tag + 21 + self.cid.length()).to_int64()
  guard lane.send(now, frames, size) is Some(pn) else { return false }
  let dcid = self.paths.peer_cid(path)
  guard dcid.length() > 0 else { return false }
  let datagram = send_short(
    dcid,
    pn,
    4,
    frames,
    keys,
    key_phase=self.key_phase,
    path~,
  )
  self.lane_out.push((datagram, lane.peer()))
  true
}

///|
pub fn[A] Session::poll_lane(self : Session[A], now : Int64) -> (Bytes, A)? {
  self.flush_lanes(now)
  guard self.lane_out.length() > 0 else { return None }
  Some(self.lane_out.remove(0))
}

///|
fn[A] Session::flush_lanes(self : Session[A], now : Int64) -> Unit {
  guard self.app_tx is Some(_) else { return }
  for path in self.lanes.keys().collect() {
    guard path != 0UL else { continue }
    guard self.lanes.get(path) is Some(lane) else { continue }
    guard !self.paths.get(path).unwrap().abandoned else { continue }
    while lane.due() is Some(frames) {
      guard self.send_on(path, frames, now) else { break }
    }
  }
}

///|
fn[A] Session::tick_lanes(self : Session[A], now : Int64) -> Unit {
  for path in self.lanes.keys().collect() {
    guard path != 0UL else { continue }
    guard self.lanes.get(path) is Some(lane) else { continue }
    ignore(lane.on_pto(now))
  }
  self.flush_lanes(now)
}

///|
fn[A] Session::on_path_ack(
  self : Session[A],
  frame : @frame.Frame,
  path : UInt64,
  now : Int64,
) -> Unit {
  let lane = self.lane(path)
  lane.on_ack(frame, now, self.sender.ack_exponent) catch {
    _ => return self.close(frame_encoding_error, b"", now)
  }
}

///|
fn[A] Session::ack_on(
  self : Session[A],
  path : UInt64,
  delay : UInt64,
) -> @frame.Frame? {
  let space = self.core.conn.space_on(path, Level::Application)
  guard space.ack_pending() else { return None }
  let ack = space.build_ack(delay)
  if path == 0UL {
    return ack
  }
  match ack {
    Some(Ack(largest~, delay~, first_range~, ranges~)) =>
      Some(PathAck(path_id=path, largest~, delay~, first_range~, ranges~))
    Some(AckEcn(largest~, delay~, first_range~, ranges~, ect0~, ect1~, ce~)) =>
      Some(
        PathAckEcn(
          path_id=path,
          largest~,
          delay~,
          first_range~,
          ranges~,
          ect0~,
          ect1~,
          ce~,
        ),
      )
    _ => None
  }
}

///|
pub extend PathMetric with Debug::{to_repr}

///|
pub extend PathMetric with Eq::{not_equal, equal}

///|
pub extend MinRtt with MultipathScheduler::{pick}

///|
pub extend RoundRobin with MultipathScheduler::{pick}

///|
pub extend Redundant with MultipathScheduler::{pick}
