// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Data and stream-count flow control (RFC 9000 §4.1, §4.6).

///|
/// The send side of one data flow-control window.
pub struct Credit {
  mut spent : UInt64
  mut limit : UInt64
}

///|
pub fn Credit::new(limit : UInt64) -> Credit {
  { spent: 0, limit, }
}

///|
pub fn Credit::available(self : Credit) -> UInt64 {
  if self.spent >= self.limit {
    0
  } else {
    self.limit - self.spent
  }
}

///|
pub fn Credit::blocked(self : Credit) -> Bool {
  self.spent >= self.limit
}

///|
pub fn Credit::sent(self : Credit) -> UInt64 {
  self.spent
}

///|
pub fn Credit::spend(self : Credit, n : UInt64) -> Unit raise Refused {
  if self.spent + n > self.limit {
    raise Exceeded(limit=self.limit, got=self.spent + n)
  }
  self.spent = self.spent + n
}

///|
pub fn Credit::grant(self : Credit, limit : UInt64) -> Unit {
  if limit > self.limit {
    self.limit = limit
  }
}

///|
/// Fraction of window reclaimed before emitting a MAX_DATA / MAX_STREAM_DATA update.
pub let ratio : Double = 0.5

///|
/// The receive side of one data flow-control window.
pub struct Window {
  mut received : UInt64
  mut consumed : UInt64
  mut limit : UInt64
  size : UInt64
  ratio : Double
}

///|
pub fn Window::new(size : UInt64, ratio~ : Double = ratio) -> Window {
  { received: 0, consumed: 0, limit: size, size, ratio, }
}

///|
pub fn Window::limit(self : Window) -> UInt64 {
  self.limit
}

///|
pub fn Window::consumed(self : Window) -> UInt64 {
  self.consumed
}

///|
pub fn Window::arrived(self : Window, offset : UInt64) -> Unit raise Refused {
  if offset > self.limit {
    raise Exceeded(limit=self.limit, got=offset)
  }
  if offset > self.received {
    self.received = offset
  }
}

///|
pub fn Window::consume(self : Window, n : UInt64) -> Unit {
  self.consumed = self.consumed + n
}

///|
pub fn Window::should_grant(self : Window) -> Bool {
  let want = self.consumed + self.size
  want >= self.limit + (self.size.to_double() * self.ratio).to_uint64()
}

///|
pub fn Window::grant(self : Window) -> UInt64 {
  self.limit = self.consumed + self.size
  self.limit
}

///|
/// Stream-count quota (RFC 9000 §4.6).
pub struct Quota {
  mut limit : UInt64
  mut opened : UInt64
}

///|
pub fn Quota::new(limit : UInt64) -> Quota {
  { limit, opened: 0, }
}

///|
pub fn Quota::available(self : Quota) -> UInt64 {
  if self.opened >= self.limit {
    0
  } else {
    self.limit - self.opened
  }
}

///|
pub fn Quota::open(self : Quota, id : UInt64) -> Unit raise Refused {
  let seq = sequence(id) + 1
  if seq > self.limit {
    raise Exceeded(limit=self.limit, got=seq)
  }
  if seq > self.opened {
    self.opened = seq
  }
}

///|
pub fn Quota::grant(self : Quota, limit : UInt64) -> Unit {
  if limit > self.limit {
    self.limit = limit
  }
}

///|
/// Connection-wide and per-stream send credit budget.
pub struct Budget {
  connection : Credit
  streams : Map[UInt64, Credit]
  mut initial : UInt64
  mut uni : UInt64
}

///|
pub fn Budget::new(data : UInt64, stream_data : UInt64) -> Budget {
  {
    connection: Credit::new(data),
    streams: Map([]),
    initial: stream_data,
    uni: stream_data,
  }
}

///|
pub fn Budget::stream(self : Budget, id : UInt64) -> Credit {
  match self.streams.get(id) {
    Some(c) => c
    None => {
      let c = Credit::new(if is_bidi(id) { self.initial } else { self.uni })
      self.streams[id] = c
      c
    }
  }
}

///|
pub fn Budget::available(self : Budget, id : UInt64) -> UInt64 {
  let c = self.connection.available()
  let s = self.stream(id).available()
  if c < s {
    c
  } else {
    s
  }
}

///|
pub fn Budget::spend(
  self : Budget,
  id : UInt64,
  n : UInt64,
) -> Unit raise Refused {
  let s = self.stream(id)
  if s.available() < n {
    raise Exceeded(limit=s.limit, got=s.spent + n)
  }
  if self.connection.available() < n {
    raise Exceeded(limit=self.connection.limit, got=self.connection.spent + n)
  }
  s.spend(n)
  self.connection.spend(n)
}

///|
pub fn Budget::on_max_data(self : Budget, limit : UInt64) -> Unit {
  self.connection.grant(limit)
}

///|
pub fn Budget::on_max_stream_data(
  self : Budget,
  id : UInt64,
  limit : UInt64,
) -> Unit {
  self.stream(id).grant(limit)
}

///|
pub fn Budget::connection(self : Budget) -> UInt64 {
  self.connection.available()
}
