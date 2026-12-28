// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Client multipath lane helpers (draft-ietf-quic-multipath §2.3, §3, §4).

///|
fn Client::lane(self : Client, path : UInt64) -> Lane[Unit] {
  match self.lanes.get(path) {
    Some(lane) => lane
    None => {
      let lane = Lane::new(
        path,
        (),
        self.core.space_on(path, Level::Application),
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
pub fn Client::path_lane(self : Client, path : UInt64) -> Lane[Unit]? {
  self.lanes.get(path)
}

///|
pub fn Client::paths(self : Client) -> Paths {
  self.paths
}

///|
pub fn Client::add_path(
  self : Client,
  path : UInt64,
  dcid : Bytes,
  lcid : Bytes,
  now : Int64,
  nonce~ : Bytes,
  token~ : Bytes,
) -> Bool {
  guard self.phase == Active && self.tls.is_connected() else { return false }
  guard self.paths.openable(path) else { return false }
  guard dcid.length() > 0 && lcid.length() > 0 && nonce.length() == 8 else {
    return false
  }
  self.paths.bind(path, dcid)
  ignore(self.paths.bind_local(path, lcid))
  ignore(self.paths.start(path, nonce))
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
pub fn Client::send_on(
  self : Client,
  path : UInt64,
  frames : Array[@frame.Frame],
  now : Int64,
) -> Bool {
  guard self.app_tx is Some(keys) else { return false }
  guard frames.length() > 0 else { return false }
  if path == 0UL {
    for frame in frames {
      self.sender.queue_control(frame)
    }
    return true
  }
  let lane = self.lane(path)
  let dcid = self.paths.peer_cid(path)
  guard dcid.length() > 0 else { return false }
  let payload = @packet.payload(frames)
  let size = (payload.length() + keys.suite.tag + 21 + self.scid.length()).to_int64()
  guard lane.send(now, frames, size) is Some(pn) else { return false }
  let datagram = send_short(
    dcid,
    pn,
    4,
    frames,
    keys,
    key_phase=self.key_phase,
    path~,
  )
  self.lane_out.push((path, datagram))
  true
}

///|
pub fn Client::poll_paths(self : Client, now : Int64) -> Array[(UInt64, Bytes)] {
  let out : Array[(UInt64, Bytes)] = []
  if self.phase != Active || !self.tls.is_connected() {
    return out
  }
  for path in self.lanes.keys().collect() {
    guard path != 0UL else { continue }
    guard self.lanes.get(path) is Some(lane) else { continue }
    while lane.due() is Some(frames) {
      guard self.send_on(path, frames, now) else { break }
    }
  }
  out.append(self.lane_out)
  self.lane_out.clear()
  if out.length() > 0 {
    self.last_tx = now
  }
  out
}

///|
fn Client::tick_paths(self : Client, now : Int64) -> Unit {
  for path in self.lanes.keys().collect() {
    guard path != 0UL else { continue }
    guard self.lanes.get(path) is Some(lane) else { continue }
    ignore(lane.on_pto(now))
  }
}

///|
fn Client::on_path_ack(
  self : Client,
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
fn Client::ack_on(
  self : Client,
  path : UInt64,
  delay : UInt64,
) -> @frame.Frame? {
  let space = self.core.space_on(path, Level::Application)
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
