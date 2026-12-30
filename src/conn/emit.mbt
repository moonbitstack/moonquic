// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// QUIC send loop packet assembly, retransmission, ACK settlement, and PTO handling.

///|
fn Sender::materialize(self : Sender, send : @stream.Chunk) -> @frame.Frame {
  let out = Buffer()
  let stop = send.offset + send.length
  if self.held.get(send.stream) is Some(held) {
    for part in held.parts {
      let end = part.offset + part.bytes.length().to_uint64()
      if end <= send.offset || part.offset >= stop {
        continue
      }
      let from = if send.offset > part.offset {
        (send.offset - part.offset).to_int()
      } else {
        0
      }
      let to = if stop < end {
        (stop - part.offset).to_int()
      } else {
        part.bytes.length()
      }
      out.write_bytesview(part.bytes[from:to])
    }
  }
  Stream(id=send.stream, offset=send.offset, fin=send.fin, data=out.to_bytes())
}

///|
fn Sender::next_chunk(self : Sender) -> Reliable[@stream.Chunk]? raise {
  while self.retransmit.length() > 0 {
    let chunk = self.retransmit.remove(0)
    if chunk.state is Queued &&
      (self.held.contains(chunk.value.stream) || chunk.value.length == 0UL) {
      return Some(chunk)
    }
  }
  self.sched.next().map(chunk => { value: chunk, state: Queued, })
}

///|
pub fn Sender::poll_send(
  self : Sender,
  now : Int64,
  zero~ : Bool = false,
) -> (Int64, Array[@frame.Frame])? raise {
  let probing = self.probes > 0
  guard self.recovery.can_send(1L) || probing else { return None }
  guard probing || self.pacer.allow(now, self.max_datagram) else { return None }
  let frames : Array[@frame.Frame] = []
  let carried : Carried = { chunks: [], control: [], }
  let mut size = 0
  while self.control.length() > 0 {
    if self.control[0].state is Settled {
      self.control.remove(0) |> ignore
      continue
    }
    if zero && !permitted_zero_rtt(self.control[0].value) {
      break
    }
    let cost = @frame.encode(self.control[0].value).length()
    if size > 0 && size + cost > control_room {
      break
    }
    let frame = self.control.remove(0)
    frame.state = Sent(self.next_pn)
    frames.push(frame.value)
    carried.control.push(frame)
    size = size + cost
  }
  if self.datagrams.length() > 0 {
    let data = self.datagrams.remove(0)
    let frame : @frame.Frame = @frame.Datagram(data~)
    frames.push(frame)
    size = size + @frame.encode(frame).length()
  } else if self.next_chunk() is Some(chunk) {
    chunk.state = Sent(self.next_pn)
    let frame = self.materialize(chunk.value)
    frames.push(frame)
    carried.chunks.push(chunk)
    size = size + chunk.value.length.to_int()
  }
  if frames.length() == 0 && probing {
    frames.push(Ping)
    size = 1
  }
  guard frames.length() > 0 else { return None }
  if probing {
    self.probes = self.probes - 1
  }
  self.pacer.spend(now, size.to_int64())
  let pn = self.next_pn
  self.next_pn = self.next_pn + 1L
  self.recovery.on_sent(pn, at=now, size=size.to_int64())
  self.in_packet[pn] = carried
  Some((pn, frames))
}

///|
pub fn Sender::requeue_all(self : Sender) -> Unit {
  for pn in self.in_packet.keys().collect() {
    self.requeue(pn)
  }
  self.probes = 0
}

///|
fn Sender::requeue(self : Sender, pn : Int64, probe~ : Bool = false) -> Unit {
  guard self.in_packet.get(pn) is Some(carried) else { return }
  if !probe {
    self.in_packet.remove(pn)
  }
  for chunk in carried.chunks {
    if chunk.carried_by(pn) {
      chunk.state = Queued
      self.retransmit.push(chunk)
    }
  }
  for frame in carried.control {
    if frame.carried_by(pn) {
      frame.state = Queued
      self.control.push(frame)
    }
  }
}

///|
fn Sender::settle(self : Sender, pn : Int64) -> Unit {
  guard self.in_packet.get(pn) is Some(carried) else { return }
  self.in_packet.remove(pn)
  for frame in carried.control {
    frame.state = Settled
  }
  for item in carried.chunks {
    if item.state is Settled {
      continue
    }
    item.state = Settled
    let chunk = item.value
    guard self.held.get(chunk.stream) is Some(held) else { continue }
    let stop = chunk.offset + chunk.length
    for part in held.parts {
      let end = part.offset + part.bytes.length().to_uint64()
      let from = if chunk.offset > part.offset {
        chunk.offset
      } else {
        part.offset
      }
      let to = if stop < end { stop } else { end }
      if to > from {
        part.live = part.live - (to - from)
      }
    }
    while held.parts.length() > 0 && held.parts[0].live == 0UL {
      held.parts.remove(0) |> ignore
    }
    if held.finished && held.parts.length() == 0 {
      self.held.remove(chunk.stream)
    }
  }
}

///|
pub fn Sender::on_ack(
  self : Sender,
  frame : @frame.Frame,
  now : Int64,
) -> Unit raise {
  let delay = match frame {
    Ack(delay~, ..) | AckEcn(delay~, ..) =>
      delay.reinterpret_as_int64() << self.ack_exponent
    _ => 0L
  }
  let lost = self.recovery.on_ack(frame, now, ack_delay=delay)
  if self.probes > 0 && self.recovery.flight.packets.is_empty() {
    self.probes = 0
  }
  self.pacer.set_rate(self.recovery.pacing_rate())
  for pn in lost {
    self.requeue(pn)
  }
  let acked = frame.acked()
  for pn in self.in_packet.keys().collect() {
    let number = pn.reinterpret_as_uint64()
    if acked.iter().any(r => number >= r.0 && number <= r.1) {
      self.settle(pn)
    }
  }
}

///|
pub fn Sender::on_pto_timeout(self : Sender, now : Int64) -> Bool {
  guard self.recovery.pto_deadline() is Some(deadline) else { return false }
  guard now >= deadline else { return false }
  let out = self.recovery.outstanding()
  guard out.length() > 0 else { return false }
  let oldest = out.filter(pn => {
    guard self.in_packet.get(pn) is Some(carried) else { return false }
    carried.chunks.any(c => c.carried_by(pn)) ||
    carried.control.any(c => c.carried_by(pn))
  })
  oldest.sort()
  for pn in oldest[:if oldest.length() < 2 { oldest.length() } else { 2 }] {
    self.requeue(pn, probe=true)
  }
  self.probes = 2
  self.recovery.on_pto()
  true
}

///|
pub fn Sender::outstanding(self : Sender) -> Array[Int64] {
  self.recovery.outstanding()
}

///|
pub fn Sender::window(self : Sender) -> Int64 {
  self.recovery.window()
}

///|
pub fn Sender::pacing_rate(self : Sender) -> Double {
  self.pacer.rate()
}

///|
pub fn Sender::paced_at(self : Sender, now : Int64) -> Int64? {
  self.pacer.next_at(now, self.max_datagram)
}
