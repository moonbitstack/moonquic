// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// The ACK frame's range encoding (RFC 9000 §19.3.1).

///|
/// A malformed ACK frame: its fields do not describe a packet-number set.
#derive(Eq)
pub(all) suberror Refused {
  Malformed(String)
}

///|
pub extend Refused with Eq::{not_equal, equal}

///|
/// Refused ACKs print as the fault they are.
pub impl Show for Refused with fn output(self, logger) {
  match self {
    Malformed(m) => logger.write_string("Malformed(" + m + ")")
  }
}

///|
pub impl @moonward.ErrorClassified for Refused with fn error_class(_self) {
  @moonward.ErrorClass::Refused
}

///|
/// The packet numbers seen, held as ascending, non-overlapping, non-adjacent inclusive
/// runs `[lo, hi]`.
pub struct Seen {
  mut runs : Array[(UInt64, UInt64)]
}

///|
/// An empty set: nothing received yet.
pub fn Seen::new() -> Seen {
  { runs: [], }
}

///|
/// Whether nothing has been received.
pub fn Seen::is_empty(self : Seen) -> Bool {
  self.runs.length() == 0
}

///|
/// The largest packet number received, or `None` when empty.
pub fn Seen::largest(self : Seen) -> UInt64? {
  if self.runs.length() == 0 {
    None
  } else {
    Some(self.runs[self.runs.length() - 1].1)
  }
}

///|
/// Whether packet number `pn` has been received.
pub fn Seen::contains(self : Seen, pn : UInt64) -> Bool {
  for run in self.runs {
    if pn >= run.0 && pn <= run.1 {
      return true
    }
  }
  false
}

///|
/// The packet numbers as ascending inclusive ranges.
pub fn Seen::ranges(self : Seen) -> Array[(UInt64, UInt64)] {
  self.runs.copy()
}

///|
/// Record that packet number `pn` arrived. Out-of-order and duplicate numbers are
/// absorbed: the runs stay ascending and disjoint however they come in.
pub fn Seen::add(self : Seen, pn : UInt64) -> Unit {
  self.runs.push((pn, pn))
  self.runs = coalesce(self.runs)
}

///|
/// The ACK frame fields for the current set: the Largest Acknowledged, the First ACK
/// Range (how many contiguous packets below the largest are acked), and the descending
/// `(Gap, ACK Range Length)` list. `None` when nothing has been received.
pub fn Seen::fields(self : Seen) -> (UInt64, UInt64, Array[(UInt64, UInt64)])? {
  let n = self.runs.length()
  if n == 0 {
    return None
  }
  let (top_lo, top_hi) = self.runs[n - 1]
  let largest = top_hi
  let first_range = top_hi - top_lo
  let pairs : Array[(UInt64, UInt64)] = []
  let mut prev_smallest = top_lo
  for i = n - 2; i >= 0; i = i - 1 {
    let (lo, hi) = self.runs[i]
    let gap = prev_smallest - hi - 2
    let length = hi - lo
    pairs.push((gap, length))
    prev_smallest = lo
  }
  Some((largest, first_range, pairs))
}

///|
/// The set an ACK frame's fields describe, the inverse of `fields`.
pub fn Seen::read(
  largest : UInt64,
  first_range : UInt64,
  pairs : Array[(UInt64, UInt64)],
) -> Seen raise Refused {
  let out : Array[(UInt64, UInt64)] = []
  if first_range > largest {
    raise Malformed("First ACK Range larger than Largest Acknowledged")
  }
  let mut smallest = largest - first_range
  out.push((smallest, largest))
  for pair in pairs {
    let (gap, length) = pair
    if smallest < gap + 2 {
      raise Malformed("ACK gap underflows the packet-number space")
    }
    let hi = smallest - gap - 2
    if length > hi {
      raise Malformed("ACK Range Length underflows")
    }
    let lo = hi - length
    out.push((lo, hi))
    smallest = lo
  }
  { runs: out.rev(), }
}

///|
/// The packet numbers an ACK or ACK_ECN frame acknowledges, as ascending inclusive
/// ranges; empty for every other frame.
pub fn Frame::acked(self : Frame) -> Array[(UInt64, UInt64)] raise Refused {
  match self {
    Ack(largest~, first_range~, ranges~, ..)
    | AckEcn(largest~, first_range~, ranges~, ..)
    | PathAck(largest~, first_range~, ranges~, ..)
    | PathAckEcn(largest~, first_range~, ranges~, ..) =>
      Seen::read(largest, first_range, ranges).ranges()
    _ => []
  }
}

///|
/// Sort runs by low bound and merge any that overlap or sit next to each other.
fn coalesce(runs : Array[(UInt64, UInt64)]) -> Array[(UInt64, UInt64)] {
  let sorted = runs.copy()
  sorted.sort_by((a, b) => a.0.compare(b.0))
  let out : Array[(UInt64, UInt64)] = []
  for run in sorted {
    let (lo, hi) = run
    if out.length() == 0 {
      out.push((lo, hi))
      continue
    }
    let (last_lo, last_hi) = out[out.length() - 1]
    if lo <= last_hi + 1 {
      if hi > last_hi {
        out[out.length() - 1] = (last_lo, hi)
      }
    } else {
      out.push((lo, hi))
    }
  }
  out
}

///|
pub extend Refused with Show::{to_string, output}
