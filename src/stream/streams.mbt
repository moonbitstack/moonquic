// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Connection-level receive stream lifecycle table (RFC 9000 §2–§4).

///|
struct Incoming {
  assembler : Assembler
  window : Window
  mut highest : UInt64
}

///|
priv struct Gone {
  mut floor : UInt64
  above : Set[UInt64]
}

///|
fn Gone::new() -> Gone {
  { floor: 0, above: Set([]), }
}

///|
fn Gone::has(self : Gone, seq : UInt64) -> Bool {
  seq < self.floor || self.above.contains(seq)
}

///|
fn Gone::add(self : Gone, seq : UInt64) -> Unit {
  self.above.insert(seq)
  while self.above.contains(self.floor) {
    self.above.remove(self.floor)
    self.floor = self.floor + 1
  }
}

///|
/// A connection's receiving streams and its connection-wide receive window.
pub struct Streams {
  streams : Map[UInt64, Incoming]
  connection : Window
  mut charged : UInt64
  size : UInt64
  bidi : Quota
  uni : Quota
  server : Bool
  bidi_size : UInt64
  uni_size : UInt64
  mut bidi_closed : UInt64
  mut uni_closed : UInt64
  priv bidi_gone : Gone
  priv uni_gone : Gone
}

///|
pub fn Streams::new(
  data : UInt64,
  stream_data : UInt64,
  server~ : Bool,
  bidi? : Quota,
  uni? : Quota,
) -> Streams {
  let bidi = match bidi {
    Some(q) => q
    None => Quota::new(100)
  }
  let uni = match uni {
    Some(q) => q
    None => Quota::new(100)
  }
  {
    streams: Map([]),
    connection: Window::new(data),
    charged: 0,
    size: stream_data,
    bidi,
    uni,
    server,
    bidi_size: bidi.limit,
    uni_size: uni.limit,
    bidi_closed: 0,
    uni_closed: 0,
    bidi_gone: Gone::new(),
    uni_gone: Gone::new(),
  }
}

///|
pub fn Streams::on_stream(
  self : Streams,
  id : UInt64,
  offset : UInt64,
  data : Bytes,
  fin~ : Bool,
) -> Bytes raise Refused {
  self.accept(id, offset, data, fin~)
  self.read(id)
}

///|
pub fn Streams::accept(
  self : Streams,
  id : UInt64,
  offset : UInt64,
  data : Bytes,
  fin~ : Bool,
) -> Unit raise Refused {
  if !is_local(id, server=self.server) {
    let gone = if is_bidi(id) { self.bidi_gone } else { self.uni_gone }
    if gone.has(sequence(id)) {
      return
    }
    (if is_bidi(id) { self.bidi } else { self.uni }).open(id)
  }
  let s = self.open(id)
  let high = offset + data.length().to_uint64()
  s.window.arrived(high)
  if high > s.highest {
    self.charged = self.charged + (high - s.highest)
    s.highest = high
  }
  self.connection.arrived(self.charged)
  s.assembler.insert(offset, data, fin~)
}

///|
pub fn Streams::on_reset(
  self : Streams,
  id : UInt64,
  final_size : UInt64,
) -> Unit raise Refused {
  guard self.streams.get(id) is Some(s) else { return }
  if final_size < s.highest {
    raise Conflict("RESET_STREAM below the data already received")
  }
  if s.assembler.final_size() is Some(known) && known != final_size {
    raise Conflict("RESET_STREAM moved the final size")
  }
  self.charged = self.charged + (final_size - s.highest)
  s.highest = final_size
  self.connection.arrived(self.charged)
  let buffered = s.assembler.read()
  self.take(s, buffered.length().to_uint64())
  self.connection.consume(final_size - s.window.consumed())
}

///|
pub fn Streams::finished(self : Streams, id : UInt64) -> Bool {
  match self.streams.get(id) {
    Some(s) => s.assembler.complete()
    None => true
  }
}

///|
pub fn Streams::release(self : Streams, id : UInt64) -> Unit {
  guard self.streams.contains(id) else { return }
  self.streams.remove(id)
  if !is_local(id, server=self.server) {
    if is_bidi(id) {
      self.bidi_closed = self.bidi_closed + 1
      self.bidi_gone.add(sequence(id))
    } else {
      self.uni_closed = self.uni_closed + 1
      self.uni_gone.add(sequence(id))
    }
  }
}

///|
pub fn Streams::max_streams(self : Streams, bidi~ : Bool) -> UInt64? {
  let (quota, size, closed) = if bidi {
    (self.bidi, self.bidi_size, self.bidi_closed)
  } else {
    (self.uni, self.uni_size, self.uni_closed)
  }
  let want = closed + size
  guard want >= quota.limit + size / 2UL else { return None }
  quota.grant(want)
  Some(want)
}

///|
pub fn Streams::read(self : Streams, id : UInt64) -> Bytes {
  match self.streams.get(id) {
    Some(s) => {
      let out = s.assembler.read()
      self.take(s, out.length().to_uint64())
      out
    }
    None => b""
  }
}

///|
fn Streams::open(self : Streams, id : UInt64) -> Incoming {
  match self.streams.get(id) {
    Some(s) => s
    None => {
      let s = {
        assembler: Assembler::new(),
        window: Window::new(self.size),
        highest: 0,
      }
      self.streams[id] = s
      s
    }
  }
}

///|
fn Streams::take(self : Streams, s : Incoming, n : UInt64) -> Unit {
  if n > 0 {
    s.window.consume(n)
    self.connection.consume(n)
  }
}

///|
pub fn Streams::count(self : Streams) -> Int32 {
  self.streams.length()
}

///|
pub fn Streams::contains(self : Streams, id : UInt64) -> Bool {
  self.streams.contains(id)
}

///|
pub fn Streams::limit(self : Streams, bidi~ : Bool) -> UInt64 {
  if bidi {
    self.bidi.limit
  } else {
    self.uni.limit
  }
}

///|
pub fn Streams::window(self : Streams, id : UInt64) -> Window {
  self.open(id).window
}

///|
pub fn Streams::max_data(self : Streams) -> UInt64? {
  if self.connection.should_grant() {
    Some(self.connection.grant())
  } else {
    None
  }
}

///|
pub fn Streams::max_stream_data(self : Streams, id : UInt64) -> UInt64? {
  guard self.streams.get(id) is Some(s) else { return None }
  let w = s.window
  if w.should_grant() {
    Some(w.grant())
  } else {
    None
  }
}
