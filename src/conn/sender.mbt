// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC send loop state and queueing API (RFC 9000 §13, RFC 9002).

///|
let control_room : Int32 = 64

///|
priv struct Part {
  offset : UInt64
  bytes : Bytes
  mut live : UInt64
}

///|
priv struct Held {
  parts : Array[Part]
  mut end : UInt64
  mut finished : Bool
}

///|
priv struct Reliable[T] {
  value : T
  mut state : Delivery
}

///|
priv enum Delivery {
  Queued
  Sent(Int64)
  Settled
}

///|
fn[T] Reliable::carried_by(self : Reliable[T], pn : Int64) -> Bool {
  self.state is Sent(owner) && owner == pn
}

///|
priv struct Carried {
  chunks : Array[Reliable[@stream.Chunk]]
  control : Array[Reliable[@frame.Frame]]
}

///|
/// A connection's send state for one packet-number space.
pub struct Sender {
  sched : @stream.Scheduler
  recovery : @recovery.State
  priv held : Map[UInt64, Held]
  priv control : Array[Reliable[@frame.Frame]]
  priv in_packet : Map[Int64, Carried]
  priv retransmit : Array[Reliable[@stream.Chunk]]
  priv datagrams : Array[Bytes]
  mut datagram_max : UInt64
  max_datagram : Int64
  mut next_pn : Int64
  mut ack_exponent : Int32
  mut probes : Int32
  priv pacer : @recovery.Pacer
}

///|
pub fn Sender::new(
  initial_max_data : UInt64,
  initial_max_stream_data : UInt64,
  max_datagram_size : Int64,
  max_ack_delay : Int64,
  granularity : Int64,
  max_frame : UInt64,
) -> Sender {
  {
    sched: @stream.Scheduler::new(
      @stream.Budget::new(initial_max_data, initial_max_stream_data),
      frame=max_frame,
    ),
    recovery: @recovery.State::new(
      policy=@recovery.Policy::new(
        datagram=max_datagram_size,
        ack_delay=max_ack_delay,
        granularity~,
      ),
    ),
    held: Map([]),
    control: [],
    in_packet: Map([]),
    retransmit: [],
    datagrams: [],
    datagram_max: 0UL,
    max_datagram: max_datagram_size,
    next_pn: 0L,
    ack_exponent: 3,
    probes: 0,
    pacer: @recovery.Pacer::new(burst_bytes=burst_of(max_datagram_size)),
  }
}

///|
fn burst_of(datagram : Int64) -> Int64 {
  10L * datagram
}

///|
pub fn Sender::advance_past(self : Sender, pn : Int64) -> Unit {
  if pn >= self.next_pn {
    self.next_pn = pn + 1L
  }
}

///|
pub fn Sender::queue_stream(self : Sender, id : UInt64, bytes : Bytes) -> Unit {
  guard bytes.length() > 0 else { return }
  let held = match self.held.get(id) {
    Some(h) => h
    None => {
      let h : Held = { parts: [], end: 0UL, finished: false, }
      self.held[id] = h
      h
    }
  }
  let size = bytes.length().to_uint64()
  held.parts.push({ offset: held.end, bytes, live: size, })
  held.end = held.end + size
  self.sched.queue(id, size)
}

///|
pub fn Sender::on_peer_datagram(self : Sender, limit : UInt64) -> Unit {
  self.datagram_max = limit
}

///|
pub fn Sender::queue_datagram(self : Sender, data : Bytes) -> Bool {
  let size = data.length().to_uint64()
  if self.datagram_max == 0UL || size + 9UL > self.datagram_max {
    return false
  }
  let reserve : UInt64 = 128
  if size + reserve > self.max_datagram.reinterpret_as_uint64() {
    return false
  }
  self.datagrams.push(data)
  true
}

///|
pub fn Sender::pending_datagrams(self : Sender) -> Int32 {
  self.datagrams.length()
}

///|
pub fn Sender::queue_fin(self : Sender, id : UInt64) -> Unit {
  self.sched.queue_fin(id)
  if self.held.get(id) is Some(held) {
    held.finished = true
  }
}

///|
pub fn Sender::queue_control(self : Sender, frame : @frame.Frame) -> Unit {
  self.control.push({ value: frame, state: Queued, })
}

///|
pub fn Sender::on_max_data(self : Sender, new_max : UInt64) -> Unit {
  self.sched.on_max_data(new_max)
}

///|
pub fn Sender::on_max_stream_data(
  self : Sender,
  id : UInt64,
  new_max : UInt64,
) -> Unit {
  self.sched.on_max_stream_data(id, new_max)
}

///|
pub fn Sender::abandon(self : Sender, id : UInt64, code : UInt64) -> Unit {
  guard self.held.get(id) is Some(held) else { return }
  self.held.remove(id)
  self.sched.cancel(id)
  self.queue_control(ResetStream(id~, error_code=code, final_size=held.end))
}

///|
pub fn Sender::buffered(self : Sender, id : UInt64) -> UInt64 {
  match self.held.get(id) {
    Some(h) => h.parts.fold(init=0UL, (sum, p) => sum + p.live)
    None => 0UL
  }
}
