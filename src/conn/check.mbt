// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

// Reserved-bit check and transport-parameter validation (RFC 9000 §7.4, §17, §18.2).

///|
fn reserved_set(
  packet : Bytes,
  keys : @crypto.Keys,
  at : Int32,
  short~ : Bool,
) -> Bool {
  let (plain, _) = keys.unprotect(packet[:], at~)
  let bits = if short { 0x18 } else { 0x0c }
  (plain[0].to_int() & bits) != 0
}

///|
fn params_fault(params : ArrayView[Param], server~ : Bool) -> Fault? {
  let seen : Array[Kind] = []
  for param in params {
    if seen.contains(param.kind) {
      return Some({
        code: transport_parameter_error,
        reason: b"a transport parameter declared twice",
      })
    }
    seen.push(param.kind)
    if server && param.kind.server_only() {
      return Some({
        code: transport_parameter_error,
        reason: b"a client declared a server's parameter",
      })
    }
    if param.kind == StatelessResetToken && param.value.length() != 16 {
      return Some({
        code: transport_parameter_error,
        reason: b"a stateless reset token that is not 16 bytes",
      })
    }
    if param.kind == PreferredAddress && param.value.length() < 41 {
      return Some({
        code: transport_parameter_error,
        reason: b"a preferred address too short to hold one",
      })
    }
    match param.kind {
      OriginalDcid | InitialScid | RetryScid =>
        if param.value.length() > max_cid {
          return Some({
            code: transport_parameter_error,
            reason: b"a connection id longer than 20 bytes",
          })
        }
      MaxIdleTimeout
      | MaxUdpPayload
      | MaxData
      | MaxStreamDataBidiLocal
      | MaxStreamDataBidiRemote
      | MaxStreamDataUni
      | MaxStreamsBidi
      | MaxStreamsUni
      | AckDelayExponent
      | MaxAckDelay
      | ActiveConnectionIdLimit
      | MaxDatagramFrameSize
      | InitialMaxPathId => {
        let value = match param.as_int() {
          Some(value) => value
          None =>
            return Some({
              code: transport_parameter_error,
              reason: b"a parameter whose value is not a varint",
            })
        }
        let fault = match param.kind {
          MaxUdpPayload if value < min_udp_payload =>
            Some(b"max_udp_payload_size below 1200")
          AckDelayExponent if value > max_ack_exponent =>
            Some(b"ack_delay_exponent above 20")
          MaxAckDelay if value >= max_ack_delay =>
            Some(b"max_ack_delay at or above 2^14")
          MaxStreamsBidi | MaxStreamsUni if value > max_streams =>
            Some(b"a stream count past the stream-number space")
          ActiveConnectionIdLimit if value < 2UL =>
            Some(b"active_connection_id_limit below two")
          InitialMaxPathId if value > max_path_id =>
            Some(b"initial_max_path_id past 2^32-1")
          _ => None
        }
        if fault is Some(reason) {
          return Some({ code: transport_parameter_error, reason, })
        }
      }
      _ => ()
    }
  }
  None
}
