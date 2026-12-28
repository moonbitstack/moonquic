// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// In-flight packet ledger and packet/time threshold loss detection (RFC 9002 §6.1).

///|
/// A sent, not yet acknowledged ack-eliciting packet (RFC 9002 §A.1).
#derive(Eq, Debug)
pub(all) struct Sent {
  pn : Int64
  at : Int64
  size : Int64
}

///|
/// What is outstanding in one packet-number space.
pub struct Flight {
  mut packets : Array[Sent]
  mut largest_acked : Int64
}

///|
pub fn Flight::new() -> Flight {
  { packets: [], largest_acked: -1L, }
}

///|
pub fn Flight::on_sent(
  self : Flight,
  pn : Int64,
  at~ : Int64,
  size~ : Int64,
) -> Unit {
  self.packets.push({ pn, at, size, })
}

///|
/// Drop every outstanding packet in `ranges` and return the bytes freed.
pub fn Flight::on_ack(self : Flight, ranges : Array[(Int64, Int64)]) -> Int64 {
  let kept : Array[Sent] = []
  let mut freed = 0L
  for p in self.packets {
    let mut acked = false
    for r in ranges {
      if p.pn >= r.0 && p.pn <= r.1 {
        acked = true
        break
      }
    }
    if acked {
      freed = freed + p.size
    } else {
      kept.push(p)
    }
  }
  self.packets = kept
  for r in ranges {
    if r.1 > self.largest_acked {
      self.largest_acked = r.1
    }
  }
  freed
}

///|
/// Declare lost every outstanding packet beyond packet or time thresholds.
pub fn Flight::lost(
  self : Flight,
  now : Int64,
  packets~ : Int64,
  time~ : Int64,
) -> Array[Sent] {
  let lost : Array[Sent] = []
  let kept : Array[Sent] = []
  for p in self.packets {
    let by_order = self.largest_acked >= 0L &&
      self.largest_acked - p.pn >= packets
    let by_time = self.largest_acked > p.pn && now - p.at >= time
    if by_order || by_time {
      lost.push(p)
    } else {
      kept.push(p)
    }
  }
  self.packets = kept
  lost
}

///|
pub fn Flight::time_of(self : Flight, pn : Int64) -> Int64? {
  for p in self.packets {
    if p.pn == pn {
      return Some(p.at)
    }
  }
  None
}

///|
pub fn Flight::outstanding(self : Flight) -> Array[Int64] {
  self.packets.map(p => p.pn)
}

///|
pub fn Flight::largest_acked(self : Flight) -> Int64 {
  self.largest_acked
}

///|
pub extend Sent with Debug::{to_repr}

///|
pub extend Sent with Eq::{not_equal, equal}
