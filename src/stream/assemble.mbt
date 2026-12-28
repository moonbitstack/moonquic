// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Stream reassembly (RFC 9000 §2.2).

///|
/// Default maximum buffered bytes ahead of the read cursor.
pub let limit : UInt64 = 1 << 20

///|
/// A stream's out-of-order reassembly buffer.
pub struct Assembler {
  mut consumed : UInt64
  mut runs : Array[(UInt64, Bytes)]
  mut final_size : UInt64?
  limit : UInt64
}

///|
pub fn Assembler::new(limit~ : UInt64 = limit) -> Assembler {
  { consumed: 0, runs: [], final_size: None, limit, }
}

///|
pub fn Assembler::limit(self : Assembler) -> UInt64 {
  self.limit
}

///|
pub fn Assembler::consumed(self : Assembler) -> UInt64 {
  self.consumed
}

///|
pub fn Assembler::final_size(self : Assembler) -> UInt64? {
  self.final_size
}

///|
pub fn Assembler::buffered(self : Assembler) -> UInt64 {
  let mut n = 0UL
  for run in self.runs {
    n = n + run.1.length().to_uint64()
  }
  n
}

///|
pub fn Assembler::complete(self : Assembler) -> Bool {
  match self.final_size {
    Some(size) => self.consumed == size && self.runs.length() == 0
    None => false
  }
}

///|
pub fn Assembler::insert(
  self : Assembler,
  offset : UInt64,
  data : Bytes,
  fin~ : Bool,
) -> Unit raise Refused {
  let stop = offset + data.length().to_uint64()
  if fin {
    match self.final_size {
      Some(size) =>
        if size != stop {
          raise Conflict("a second fin fixes a different final size")
        }
      None => self.final_size = Some(stop)
    }
  }
  match self.final_size {
    Some(size) => if stop > size { raise Conflict("data past the final size") }
    None => ()
  }
  let mut start = offset
  let mut payload = data
  if start < self.consumed {
    let skip = self.consumed - start
    if skip >= payload.length().to_uint64() {
      return
    }
    payload = payload[skip.to_int():payload.length()].to_owned()
    start = self.consumed
  }
  if payload.length() == 0 {
    return
  }
  let buffered = self.buffered() + payload.length().to_uint64()
  if buffered > self.limit {
    raise Exceeded(limit=self.limit, got=buffered)
  }
  self.runs.push((start, payload))
  self.runs = coalesce(self.runs)
}

///|
pub fn Assembler::read(self : Assembler) -> Bytes {
  let buf = Buffer()
  let mut i = 0
  while i < self.runs.length() {
    let (start, data) = self.runs[i]
    if start != self.consumed {
      break
    }
    buf.write_bytesview(data)
    self.consumed = self.consumed + data.length().to_uint64()
    i = i + 1
  }
  if i > 0 {
    self.runs = self.runs[i:self.runs.length()].to_owned()
  }
  buf.to_bytes()
}

///|
fn coalesce(
  runs : Array[(UInt64, Bytes)],
) -> Array[(UInt64, Bytes)] raise Refused {
  let sorted = runs.copy()
  sorted.sort_by((a, b) => a.0.compare(b.0))
  let out : Array[(UInt64, Bytes)] = []
  for run in sorted {
    let (start, data) = run
    let stop = start + data.length().to_uint64()
    if out.length() == 0 {
      out.push((start, data))
      continue
    }
    let (last_start, last_data) = out[out.length() - 1]
    let last_stop = last_start + last_data.length().to_uint64()
    if start > last_stop {
      out.push((start, data))
    } else if stop > last_stop {
      agree(last_start, last_data, start, data)
      let from = (last_stop - start).to_int()
      let tail = data[from:data.length()].to_owned()
      let joined = Buffer()
      joined.write_bytesview(last_data)
      joined.write_bytesview(tail)
      out[out.length() - 1] = (last_start, joined.to_bytes())
    } else {
      agree(last_start, last_data, start, data)
    }
  }
  out
}

///|
fn agree(
  a_start : UInt64,
  a : Bytes,
  b_start : UInt64,
  b : Bytes,
) -> Unit raise Refused {
  let a_stop = a_start + a.length().to_uint64()
  let b_stop = b_start + b.length().to_uint64()
  let stop = if a_stop < b_stop { a_stop } else { b_stop }
  let mut at = b_start
  while at < stop {
    if a[(at - a_start).to_int()] != b[(at - b_start).to_int()] {
      raise Conflict("a retransmission carries different bytes")
    }
    at = at + 1
  }
}
