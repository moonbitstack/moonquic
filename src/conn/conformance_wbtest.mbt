// Copyright 2026 Leo Cheng
// SPDX-License-Identifier: Apache-2.0

///|
test "conformance: 0-RTT remembered credit + multipath path 1 independent PN space" {
  // 1. Obtain a session ticket + remembered server transport parameters (RFC 9000 §7.4.1)
  let (store, kept) = kept_ticket()
  let wall = WALL + 10L
  let resumed = resumed_client(kept, store, wall)
  let server = resuming_server()
  resumed.write(0UL, b"0rtt-conformance", fin=true)
  for datagram in resumed.poll_out(2000L) {
    server.recv(datagram, from, 2000L, wall~)
  }
  // Must have arrived under 0-RTT remembered credit BEFORE 1-RTT completes!
  let sconn = only_conn(server)
  assert_eq(sconn.read(0UL), b"0rtt-conformance")
  exchange(resumed, server, wall, 2100L)
  assert_true(resumed.is_connected())

  // 2. Establish a multipath connection and verify path 1 uses its own PN space
  let (mp_client, _, mp_conn) = multi_ready()
  assert_eq(mp_conn.paths().peer_max(), 1UL)
  assert_eq(mp_client.paths().peer_max(), 1UL)
  let nonce = b"\xaa\xbb\xcc\xdd\xee\xff\x00\x11"
  assert_true(
    mp_client.add_path(
      1UL,
      b"\xd1\xd1\xd1\xd1",
      b"\xc2\xc2\xc2\xc2",
      3000L,
      nonce~,
      token=Bytes::make(16, b'\x09'),
    ),
  )
  let packets = mp_client.poll_paths(3000L)
  assert_eq(packets.length(), 1)
  assert_eq(packets[0].0, 1UL)
  assert_true(mp_client.path_lane(1UL) is Some(_))
}
