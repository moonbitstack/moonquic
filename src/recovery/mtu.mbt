// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// RFC 8899 & RFC 9000 §14.3 DPLPMTUD binary path MTU discovery state machine.

///|
/// State of DPLPMTUD path MTU probing (RFC 8899 §5.2).
#derive(Eq, Debug)
pub(all) enum MtuPhase {
  Base
  Searching
  SearchComplete
  Error
}

///|
/// RFC 8899 DPLPMTUD binary searcher. Probe losses only shrink the search ceiling
/// and must never be fed into the congestion controller.
pub struct MtuSearcher {
  base_mtu : Int32
  max_mtu : Int32
  max_probes : Int32
  mut current : Int32
  mut lo : Int32
  mut hi : Int32
  mut phase : MtuPhase
  mut inflight_probe : (Int64, Int32)?
  mut probe_count : Int32
  mut consecutive_losses : Int32
}

///|
/// Create a new searcher starting at `base_mtu` (default `1200`) up to `max_mtu` (default `1452`).
pub fn MtuSearcher::new(
  base_mtu~ : Int32 = 1200,
  max_mtu~ : Int32 = 1452,
  max_probes~ : Int32 = 3,
) -> MtuSearcher {
  let hi = if max_mtu > base_mtu { max_mtu } else { base_mtu }
  {
    base_mtu,
    max_mtu: hi,
    max_probes: if max_probes > 0 {
      max_probes
    } else {
      1
    },
    current: base_mtu,
    lo: base_mtu,
    hi,
    phase: if hi > base_mtu {
      Searching
    } else {
      Base
    },
    inflight_probe: None,
    probe_count: 0,
    consecutive_losses: 0,
  }
}

///|
pub fn MtuSearcher::current_mtu(self : MtuSearcher) -> Int32 {
  self.current
}

///|
pub fn MtuSearcher::phase(self : MtuSearcher) -> MtuPhase {
  self.phase
}

///|
/// Next probe payload size to try, or `None` when a probe is already in flight or search finished.
pub fn MtuSearcher::next_probe(self : MtuSearcher) -> Int32? {
  if self.inflight_probe is Some(_) {
    return None
  }
  match self.phase {
    SearchComplete | Error => None
    Base | Searching => {
      if self.hi <= self.lo {
        self.phase = SearchComplete
        return None
      }
      let mid = self.lo + (self.hi - self.lo + 1) / 2
      Some(mid)
    }
  }
}

///|
/// Record that a PMTU probe packet `pn` of `size` bytes was sent.
pub fn MtuSearcher::on_probe_sent(
  self : MtuSearcher,
  pn : Int64,
  size : Int32,
) -> Unit {
  self.inflight_probe = Some((pn, size))
  self.probe_count = self.probe_count + 1
  self.phase = Searching
}

///|
/// Record that a probe packet was acknowledged; raise the confirmed MTU floor.
pub fn MtuSearcher::on_probe_acked(self : MtuSearcher, pn : Int64) -> Bool {
  match self.inflight_probe {
    Some((inflight_pn, size)) =>
      if inflight_pn == pn {
        self.inflight_probe = None
        self.probe_count = 0
        self.consecutive_losses = 0
        if size > self.current {
          self.current = size
        }
        self.lo = size
        if self.hi <= self.lo {
          self.phase = SearchComplete
        }
        true
      } else {
        false
      }
    None => false
  }
}

///|
/// Record that a probe packet was lost; retry up to `max_probes`, then lower the search ceiling.
pub fn MtuSearcher::on_probe_lost(self : MtuSearcher, pn : Int64) -> Bool {
  match self.inflight_probe {
    Some((inflight_pn, size)) =>
      if inflight_pn == pn {
        self.inflight_probe = None
        if self.probe_count >= self.max_probes {
          self.probe_count = 0
          self.hi = size - 1
          if self.hi <= self.lo {
            self.hi = self.lo
            self.phase = SearchComplete
          }
        }
        true
      } else {
        false
      }
    None => false
  }
}

///|
/// Record non-probe loss of a large datagram to detect MTU black holes at runtime.
pub fn MtuSearcher::on_black_hole_signal(
  self : MtuSearcher,
  packet_size : Int32,
  threshold~ : Int32 = 3,
) -> Bool {
  if packet_size <= self.base_mtu {
    return false
  }
  self.consecutive_losses = self.consecutive_losses + 1
  if self.consecutive_losses >= threshold {
    self.consecutive_losses = 0
    self.current = self.base_mtu
    self.lo = self.base_mtu
    self.hi = packet_size - 1
    if self.hi < self.base_mtu {
      self.hi = self.base_mtu
    }
    self.inflight_probe = None
    self.probe_count = 0
    self.phase = Error
    return true
  }
  false
}

///|
/// Reset the searcher on path migration or black-hole recovery.
pub fn MtuSearcher::reset(self : MtuSearcher) -> Unit {
  self.current = self.base_mtu
  self.lo = self.base_mtu
  self.hi = self.max_mtu
  self.inflight_probe = None
  self.probe_count = 0
  self.consecutive_losses = 0
  self.phase = if self.max_mtu > self.base_mtu { Searching } else { Base }
}

///|
pub extend MtuPhase with Debug::{to_repr}

///|
pub extend MtuPhase with Eq::{not_equal, equal}
