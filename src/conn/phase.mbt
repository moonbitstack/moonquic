// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Client 1-RTT key-phase roll, stateless reset recognition, and CID retirement.

///|
fn Client::open_app(
  self : Client,
  packet : Bytes,
  keys : @crypto.Keys,
  largest : Int64,
  path~ : UInt64 = 0UL,
) -> (Array[@frame.Frame], Int64)? raise @packet.Refused {
  let n = self.scid.length()
  let opened = recv_short(packet, n, keys, largest~, path~)
  guard opened is None && self.app_rx_secret.length() > 0 else { return opened }
  let (secret, next) = roll(
    self.app_rx_secret,
    keys,
    self.suite,
    version=self.constants,
  )
  let moved = recv_short(packet, n, next, largest~, path~)
  guard moved is Some(_) else { return None }
  self.app_rx = Some(next)
  self.app_rx_secret = secret
  self.rx_phase = !self.rx_phase
  if self.rx_phase != self.key_phase {
    self.next_write_phase()
  }
  moved
}

///|
fn Client::next_write_phase(self : Client) -> Unit {
  guard self.app_tx is Some(keys) else { return }
  let (secret, next) = roll(
    self.app_tx_secret,
    keys,
    self.suite,
    version=self.constants,
  )
  self.app_tx = Some(next)
  self.app_tx_secret = secret
  self.key_phase = !self.key_phase
  self.phase_start = self.sender.next_pn
}

///|
fn Client::known_reset(self : Client, packet : BytesView) -> Bool {
  (self.reset_token is Some(token) && is_stateless_reset(packet, token[:])) ||
  self.reset_tokens.iter().any(token => is_stateless_reset(packet, token[:]))
}

///|
fn Client::on_new_id(
  self : Client,
  seq : UInt64,
  retire_prior_to : UInt64,
  cid : Bytes,
  token : Bytes,
) -> Unit {
  if self.offered_ids.iter().all(entry => entry.0 != seq) && seq > self.dcid_seq {
    self.offered_ids.push((seq, cid, token))
    self.reset_tokens.push(token)
  }
  let kept = []
  for entry in self.offered_ids {
    if entry.0 < retire_prior_to {
      self.sender.queue_control(RetireConnectionId(entry.0))
    } else {
      kept.push(entry)
    }
  }
  self.offered_ids.clear()
  self.offered_ids.append(kept)
  if self.dcid_seq < retire_prior_to {
    ignore(self.next_cid())
  }
}
