// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 9000 §9.6 / §18.2 preferred_address transport parameter using @moonip.

///|
/// A server's advertised preferred migration target (RFC 9000 §18.2).
#derive(Eq, Debug)
pub(all) struct Preferred {
  ipv4 : @moonip.AddrPort?
  ipv6 : @moonip.AddrPort?
  cid : Bytes
  reset_token : Bytes
}

///|
fn write_u16(buf : Buffer, v : Int32) -> Unit {
  buf.write_byte(((v >> 8) & 0xff).to_byte())
  buf.write_byte((v & 0xff).to_byte())
}

///|
fn read_u16(b : BytesView, at : Int32) -> Int32? {
  if at + 2 > b.length() {
    return None
  }
  Some((b[at].to_int() << 8) | b[at + 1].to_int())
}

///|
/// Encode a `Preferred` address as a `PreferredAddress` transport parameter.
pub fn Preferred::to_param(self : Preferred) -> Param {
  let buf = Buffer()
  match self.ipv4 {
    Some(ap) =>
      match ap.addr().octets4() {
        Some((a, b, c, d)) => {
          buf.write_byte(a)
          buf.write_byte(b)
          buf.write_byte(c)
          buf.write_byte(d)
          write_u16(buf, ap.port())
        }
        None =>
          for _i = 0; _i < 6; _i = _i + 1 {
            buf.write_byte(b'\x00')
          }
      }
    None =>
      for _i = 0; _i < 6; _i = _i + 1 {
        buf.write_byte(b'\x00')
      }
  }
  match self.ipv6 {
    Some(ap) =>
      match ap.addr().octets16() {
        Some(octets) => {
          buf.write_bytesview(octets[:])
          write_u16(buf, ap.port())
        }
        None =>
          for _i = 0; _i < 18; _i = _i + 1 {
            buf.write_byte(b'\x00')
          }
      }
    None =>
      for _i = 0; _i < 18; _i = _i + 1 {
        buf.write_byte(b'\x00')
      }
  }
  buf.write_byte(self.cid.length().to_byte())
  buf.write_bytesview(self.cid[:])
  buf.write_bytesview(self.reset_token[:])
  { kind: PreferredAddress, value: buf.to_bytes(), }
}

///|
/// Decode a `PreferredAddress` transport parameter value (RFC 9000 §18.2).
pub fn Preferred::decode(value : BytesView) -> Preferred? {
  if value.length() < 41 {
    return None
  }
  let v4_port = match read_u16(value, 4) {
    Some(p) => p
    None => return None
  }
  let ipv4 : @moonip.AddrPort? = if v4_port > 0 {
    let addr = @moonip.Addr::v4(value[0], value[1], value[2], value[3])
    match (@moonip.AddrPort::new(addr, v4_port) catch { _ => return None }) {
      ap => Some(ap)
    }
  } else {
    None
  }
  let v6_port = match read_u16(value, 22) {
    Some(p) => p
    None => return None
  }
  let ipv6 : @moonip.AddrPort? = if v6_port > 0 {
    let addr = @moonip.Addr::decode_at(value, offset=6, v4=false) catch {
      _ => return None
    }
    match (@moonip.AddrPort::new(addr, v6_port) catch { _ => return None }) {
      ap => Some(ap)
    }
  } else {
    None
  }
  let cid_len = value[24].to_int()
  if cid_len == 0 || cid_len > 20 || value.length() != 25 + cid_len + 16 {
    return None
  }
  let cid = value[25:25 + cid_len].to_owned()
  let reset_token = value[25 + cid_len:25 + cid_len + 16].to_owned()
  Some({ ipv4, ipv6, cid, reset_token, })
}

///|
/// Choose the preferred destination address (IPv6 first, then IPv4).
pub fn Preferred::pick(self : Preferred) -> @moonip.AddrPort? {
  match self.ipv6 {
    Some(ap) => Some(ap)
    None => self.ipv4
  }
}

///|
pub extend Preferred with Debug::{to_repr}

///|
pub extend Preferred with Eq::{not_equal, equal}
