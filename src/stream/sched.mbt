// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9218 extensible-priority stream scheduler.

///|
/// RFC 9218 stream priority: `urgency` in `0..7` (0 is highest) and `incremental`.
#derive(Eq, Debug)
pub(all) struct Priority {
  urgency : Int32
  incremental : Bool
}

///|
pub let default_priority : Priority = { urgency: 3, incremental: true, }

///|
pub fn Priority::new(
  urgency~ : Int32 = 3,
  incremental~ : Bool = false,
) -> Priority {
  let u = if urgency < 0 { 0 } else if urgency > 7 { 7 } else { urgency }
  { urgency: u, incremental, }
}

///|
#derive(Eq, Debug)
pub(all) struct Out {
  mut pending : UInt64
  mut offset : UInt64
  mut fin_queued : Bool
  mut fin_sent : Bool
}

///|
#derive(Eq, Debug)
pub(all) struct Chunk {
  stream : UInt64
  offset : UInt64
  length : UInt64
  fin : Bool
}

///|
/// Default maximum bytes of stream data per STREAM frame.
pub let frame : UInt64 = 1024

///|
/// Priority-aware scheduler (RFC 9218): lower urgency drains first; within the same urgency,
/// non-incremental streams run sequentially before incremental streams interleave round-robin.
pub struct Scheduler {
  budget : Budget
  streams : Map[UInt64, Out]
  priorities : Map[UInt64, Priority]
  order : Array[UInt64]
  mut cursor : Int32
  frame : UInt64
  opened : Set[UInt64]
}

///|
pub fn Scheduler::new(budget : Budget, frame~ : UInt64 = frame) -> Scheduler {
  {
    budget,
    streams: Map([]),
    priorities: Map([]),
    order: [],
    cursor: 0,
    frame,
    opened: Set([]),
  }
}

///|
/// Set RFC 9218 priority for stream `id`.
pub fn Scheduler::set_priority(
  self : Scheduler,
  id : UInt64,
  priority : Priority,
) -> Unit {
  self.priorities[id] = Priority::new(
    urgency=priority.urgency,
    incremental=priority.incremental,
  )
}

///|
pub fn Scheduler::priority(self : Scheduler, id : UInt64) -> Priority {
  match self.priorities.get(id) {
    Some(p) => p
    None => default_priority
  }
}

///|
pub fn Scheduler::on_params(
  self : Scheduler,
  data~ : UInt64,
  bidi~ : UInt64,
  uni~ : UInt64,
) -> Unit {
  self.budget.on_max_data(data)
  self.budget.initial = bidi
  self.budget.uni = uni
  for id, credit in self.budget.streams {
    credit.grant(if is_bidi(id) { bidi } else { uni })
  }
}

///|
pub fn Scheduler::opened(self : Scheduler, id : UInt64) -> Bool {
  self.opened.contains(id)
}

///|
pub fn Scheduler::cancel(self : Scheduler, id : UInt64) -> Unit {
  guard self.streams.contains(id) else { return }
  self.streams.remove(id)
  self.retire(id)
}

///|
fn Scheduler::retire(self : Scheduler, id : UInt64) -> Unit {
  guard self.order.search(id) is Some(at) else { return }
  self.order.remove(at) |> ignore
  self.streams.remove(id)
  if self.cursor > at {
    self.cursor = self.cursor - 1
  }
  if self.cursor >= self.order.length() {
    self.cursor = 0
  }
}

///|
pub fn Scheduler::queue(self : Scheduler, id : UInt64, n : UInt64) -> Unit {
  self.ensure(id).pending += n
}

///|
pub fn Scheduler::queue_fin(self : Scheduler, id : UInt64) -> Unit {
  self.ensure(id).fin_queued = true
}

///|
pub fn Scheduler::on_max_data(self : Scheduler, limit : UInt64) -> Unit {
  self.budget.on_max_data(limit)
}

///|
pub fn Scheduler::on_max_stream_data(
  self : Scheduler,
  id : UInt64,
  limit : UInt64,
) -> Unit {
  self.budget.on_max_stream_data(id, limit)
}

///|
fn Scheduler::ensure(self : Scheduler, id : UInt64) -> Out {
  match self.streams.get(id) {
    Some(o) => o
    None => {
      let o = { pending: 0, offset: 0, fin_queued: false, fin_sent: false, }
      self.streams[id] = o
      self.order.push(id)
      self.opened.insert(id)
      o
    }
  }
}

///|
/// Pick the next sendable chunk respecting RFC 9218 urgency and incremental fairness.
pub fn Scheduler::next(self : Scheduler) -> Chunk? raise Refused {
  let n = self.order.length()
  if n == 0 {
    return None
  }
  let mut best_at : Int32 = -1
  let mut best_prio : Int32 = 100
  for k = 0; k < n; k = k + 1 {
    let at = (self.cursor + k) % n
    let id = self.order[at]
    guard self.streams.get(id) is Some(out) else {
      abort("moonquic: the scheduler's order and streams disagree")
    }
    let window = self.budget.available(id)
    let take = min(min(out.pending, window), self.frame)
    let fin_only = out.pending == 0UL && out.fin_queued && !out.fin_sent
    if take > 0UL || fin_only {
      let p = self.priority(id)
      let rank = p.urgency * 2 + (if p.incremental { 1 } else { 0 })
      if rank < best_prio {
        best_prio = rank
        best_at = at
        if rank == 0 {
          break
        }
      }
    }
  }
  if best_at < 0 {
    return None
  }
  let id = self.order[best_at]
  guard self.streams.get(id) is Some(out) else {
    abort("moonquic: the scheduler's order and streams disagree")
  }
  let window = self.budget.available(id)
  let take = min(min(out.pending, window), self.frame)
  let p = self.priority(id)
  if take > 0UL {
    let last = take == out.pending && out.fin_queued && !out.fin_sent
    self.budget.spend(id, take)
    let chunk = { stream: id, offset: out.offset, length: take, fin: last, }
    out.offset += take
    out.pending -= take
    if last {
      out.fin_sent = true
    }
    // Non-incremental streams stay at the cursor so they finish before siblings at same urgency.
    self.cursor = if p.incremental { (best_at + 1) % n } else { best_at }
    if last {
      self.retire(id)
    }
    return Some(chunk)
  }
  out.fin_sent = true
  self.cursor = (best_at + 1) % n
  self.retire(id)
  Some({ stream: id, offset: out.offset, length: 0UL, fin: true, })
}

///|
fn min(a : UInt64, b : UInt64) -> UInt64 {
  if a < b {
    a
  } else {
    b
  }
}

///|
pub extend Priority with Debug::{to_repr}

///|
pub extend Priority with Eq::{not_equal, equal}

///|
pub extend Out with Debug::{to_repr}

///|
pub extend Out with Eq::{not_equal, equal}

///|
pub extend Chunk with Debug::{to_repr}

///|
pub extend Chunk with Eq::{not_equal, equal}
