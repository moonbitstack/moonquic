// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// A QUIC packet-number space (RFC 9000 §12.3).

///|
/// One packet-number space's send/receive numbering and acknowledgement state.
pub struct Space {
  mut next_pn : Int64
  received : @frame.Seen
  mut largest_acked : Int64?
  mut ack_eliciting_pending : Bool
}

///|
/// A fresh space: next packet number 0, nothing received or acknowledged.
pub fn Space::new() -> Space {
  {
    next_pn: 0,
    received: @frame.Seen::new(),
    largest_acked: None,
    ack_eliciting_pending: false,
  }
}

///|
/// Allocate the next packet number to send, advancing the counter.
pub fn Space::next_packet_number(self : Space) -> Int64 {
  let pn = self.next_pn
  self.next_pn = self.next_pn + 1L
  pn
}

///|
/// Skip the send counter past `pn`.
pub fn Space::advance_past(self : Space, pn : Int64) -> Unit {
  if pn >= self.next_pn {
    self.next_pn = pn + 1L
  }
}

///|
/// The largest packet number the peer has acknowledged, or `None`.
pub fn Space::largest_acked(self : Space) -> Int64? {
  self.largest_acked
}

///|
/// One past the highest packet number this space has handed out.
pub fn Space::issued(self : Space) -> Int64 {
  self.next_pn
}

///|
/// Record that packet number `pn` arrived.
pub fn Space::on_packet_received(
  self : Space,
  pn : Int64,
  ack_eliciting : Bool,
) -> Unit {
  self.received.add(pn.reinterpret_as_uint64())
  if ack_eliciting {
    self.ack_eliciting_pending = true
  }
}

///|
/// The largest packet number received in this space, or -1 before the first.
pub fn Space::largest_received(self : Space) -> Int64 {
  match self.received.largest() {
    Some(pn) => pn.reinterpret_as_int64()
    None => -1L
  }
}

///|
/// Whether packet `pn` has been processed already.
pub fn Space::seen(self : Space, pn : Int64) -> Bool {
  self.received.contains(pn.reinterpret_as_uint64())
}

///|
/// Record that the peer acknowledged up to `largest`, advancing the high-water mark.
pub fn Space::on_ack_received(self : Space, largest : Int64) -> Unit {
  match self.largest_acked {
    Some(current) => if largest > current { self.largest_acked = Some(largest) }
    None => self.largest_acked = Some(largest)
  }
}

///|
/// Whether an ACK is owed.
pub fn Space::ack_pending(self : Space) -> Bool {
  self.ack_eliciting_pending
}

///|
/// Build the ACK frame acknowledging everything received so far and clear pending.
pub fn Space::build_ack(self : Space, ack_delay : UInt64) -> @frame.Frame? {
  match self.received.fields() {
    Some((largest, first_range, pairs)) => {
      self.ack_eliciting_pending = false
      Some(Ack(largest~, delay=ack_delay, first_range~, ranges=pairs))
    }
    None => None
  }
}
