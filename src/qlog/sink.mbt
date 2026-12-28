// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Open QlogSink trait and built-in zero-I/O recorders (Noop, RFC 7464 JSON-SEQ, Ring).

///|
/// Open sink receiving structured QUIC trace events.
pub(open) trait QlogSink {
  fn record(Self, now : Int64, event : Event) -> Unit
}

///|
/// Default zero-allocation no-op sink.
pub(all) struct NoopQlog {}

///|
pub fn NoopQlog::new() -> NoopQlog {
  NoopQlog::{ }
}

///|
pub impl QlogSink for NoopQlog with fn record(_self, _now, _event) {
  ()
}

///|
/// RFC 7464 JSON-SEQ recorder (each record prefixed by ASCII RS `0x1e` and ended with `\n`).
pub struct JsonSeqQlog {
  buf : StringBuilder
  mut count : Int32
}

///|
pub fn JsonSeqQlog::new() -> JsonSeqQlog {
  { buf: StringBuilder(), count: 0, }
}

///|
pub impl QlogSink for JsonSeqQlog with fn record(self, now, event) {
  self.buf.write_char('\u{001e}')
  self.buf.write_string(event.to_json_line(now))
  self.buf.write_char('\n')
  self.count = self.count + 1
}

///|
pub fn JsonSeqQlog::count(self : JsonSeqQlog) -> Int32 {
  self.count
}

///|
pub fn JsonSeqQlog::to_string(self : JsonSeqQlog) -> String {
  self.buf.to_string()
}

///|
/// Fixed-capacity in-memory ring buffer recorder for post-mortem black-box diagnostics.
pub struct RingQlog {
  cap : Int32
  entries : Array[(Int64, Event)]
  mut head : Int32
}

///|
pub fn RingQlog::new(cap~ : Int32 = 256) -> RingQlog {
  { cap: if cap > 0 { cap } else { 1 }, entries: [], head: 0, }
}

///|
pub impl QlogSink for RingQlog with fn record(self, now, event) {
  if self.entries.length() < self.cap {
    self.entries.push((now, event))
  } else {
    self.entries[self.head] = (now, event)
    self.head = (self.head + 1) % self.cap
  }
}

///|
pub fn RingQlog::length(self : RingQlog) -> Int32 {
  self.entries.length()
}

///|
/// Snapshot events in chronological order from oldest to newest.
pub fn RingQlog::snapshot(self : RingQlog) -> Array[(Int64, Event)] {
  let n = self.entries.length()
  if n < self.cap {
    return self.entries.copy()
  }
  let out : Array[(Int64, Event)] = []
  for i = 0; i < n; i = i + 1 {
    out.push(self.entries[(self.head + i) % n])
  }
  out
}

///|
pub extend NoopQlog with QlogSink::{record}

///|
pub extend JsonSeqQlog with QlogSink::{record}

///|
pub extend RingQlog with QlogSink::{record}
