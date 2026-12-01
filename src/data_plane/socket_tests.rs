// Copyright 2024 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::io::{IoSlice, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use super::test_fixture::*;
use super::*;
use crate::common::hop_field::HopField;
use crate::common::info_field::InfoField;
use crate::common::path_collection::PathCollection;
use crate::control_plane::path_metadata::{PathInterface, PathMetadata};
use crate::control_plane::policy::LeastHops;
use crate::control_plane::topology::BorderRouter;
use crate::data_plane::path::{MetaHdr, PathHeader};
use crate::data_plane::scmp::{ScmpEcho, ScmpError, ScmpErrorInfo, ScmpTraceroute, ScmpType};
use crate::data_plane::timestamp::SCM_TIMESTAMPING_LEN;

fn recv_ok(sock: &mut Socket, buf: &mut [u8]) -> RecvMsg {
    recv(sock, buf, 0).unwrap()
}

#[test]
fn test_socket_creation_errors() {
    let f = Fixture::new();
    let net = || Some(f.network.clone());
    assert_eq!(Socket::new(libc::AF_INET6, SOCK_DGRAM, 17, net()).unwrap_err(), Error::NetworkAddrFamilyMismatch);
    assert_eq!(Socket::new(12345, SOCK_DGRAM, 17, None).unwrap_err(), Error::AddrFamilyUnknown);
    assert_eq!(Socket::new(libc::AF_INET, SOCK_DGRAM, 202, net()).unwrap_err(), Error::ProtoIncompatible);
    assert_eq!(Socket::new(libc::AF_INET, libc::SOCK_STREAM, 17, net()).unwrap_err(), Error::SockTypeUnknown);
    assert_eq!(Socket::new(libc::AF_INET, SOCK_RAW, 99, net()).unwrap_err(), Error::ProtoUnknown);
}

#[test]
fn test_socket_without_network() {
    let _f = Fixture::new();
    let mut sock = Socket::new(libc::AF_INET, SOCK_DGRAM, 17, None).unwrap();

    let dst = loopback_addr(30000);
    assert_eq!(sock.send_msg(b"x", Dest::Connected, Ia(0), None, 0).unwrap_err(), Error::NetworkUnknown);
    assert_eq!(sock.connect(dst, Ia(0)).unwrap_err(), Error::NetworkUnknown);

    // Binding works, but without a network the socket has no ISD-AS.
    sock.bind(loopback_addr(0)).unwrap();
    assert_eq!(sock.local_ia().unwrap_err(), Error::NetworkUnknown);
}

#[test]
fn test_socket_bind_and_getsockname() {
    let f = Fixture::new();
    let mut sock = f.udp();

    assert_eq!(sock.local_addr().unwrap_err(), Error::NotBound);

    bind_loopback(&mut sock);
    let bound = bound_address(&sock);
    assert!(bound.is_ipv4());
    assert_eq!(bound.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_ne!(bound.port(), 0);

    assert_eq!(sock.local_ia().unwrap(), f.ia());

    assert_eq!(sock.bind(bound).unwrap_err(), Error::AlreadyBound);
}

#[test]
fn test_socket_bind_errors() {
    let f = Fixture::new();
    let mut first = f.udp();
    let mut second = f.udp();
    bind_loopback(&mut first);
    let bound = bound_address(&first);

    assert_eq!(second.bind(bound).unwrap_err(), Error::AddrInUse);

    let addr6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
    assert_eq!(second.bind(addr6).unwrap_err(), Error::AddrFamilyMismatch);
}

#[test]
fn test_socket_options() {
    let f = Fixture::new();
    let mut sock = f.udp();

    // The debug option is handled by the library itself.
    assert!(!sock.debug());
    sock.set_debug(true);
    assert!(sock.debug());

    // Everything else is passed to the underlying socket.
    set_receive_timeout(&mut sock, 1500);
    let mut actual = [0u8; std::mem::size_of::<libc::timeval>()];
    let len = sock.get_opt(libc::SOL_SOCKET, libc::SO_RCVTIMEO, &mut actual).unwrap();
    assert_eq!(len, actual.len());
    // SAFETY: timeval is plain old data and the buffer has its size.
    let tv: libc::timeval = unsafe { std::ptr::read_unaligned(actual.as_ptr() as *const libc::timeval) };
    assert_eq!(tv.tv_sec, 1);
    assert_eq!(tv.tv_usec, 500000);

    let mut unknown_option = [0u8; 4];
    assert_eq!(sock.get_opt(libc::SOL_SOCKET, 9999, &mut unknown_option).unwrap_err(), Error::SockOptInvalid);
}

#[test]
fn test_socket_unsupported_flags() {
    let f = Fixture::new();
    let mut sock = f.bound_udp();

    let dst = loopback_addr(30000);
    assert_eq!(
        sock.send_msg(b"x", Dest::Addr(dst), f.ia(), None, libc::MSG_OOB).unwrap_err(),
        Error::FlagNotImplemented
    );

    let mut buf = [0u8; 8];
    assert_eq!(recv(&mut sock, &mut buf, libc::MSG_WAITALL).unwrap_err(), Error::FlagNotImplemented);
}

#[test]
fn test_socket_send_without_destination() {
    let f = Fixture::new();
    let mut sock = f.udp();

    // Neither a destination address nor a connected socket.
    assert_eq!(sock.send_msg(b"x", Dest::Connected, Ia(0), None, 0).unwrap_err(), Error::NotConnected);
}

#[test]
fn test_socket_send_path_for_other_destination() {
    let f = Fixture::new();
    let mut sock = f.bound_udp();

    let local_ia = f.ia();
    let path = Path::new(local_ia, Ia(local_ia.0 + 1), PathType::Empty, Vec::new());

    let dst = loopback_addr(30000);
    assert_eq!(
        sock.send_msg(b"x", Dest::Addr(dst), local_ia, Some(&path), 0).unwrap_err(),
        Error::DstMismatch
    );
}

#[test]
fn test_socket_connect_address_family_mismatch() {
    let f = Fixture::new();
    let mut sock = f.udp();

    // An IPv6 destination in an IPv4 network.
    let dst = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 30000);
    assert_eq!(sock.connect(dst, f.ia()).unwrap_err(), Error::AddrFamilyMismatch);
}

#[test]
fn test_socket_sendto_applies_the_policy() {
    let f = Fixture::new();
    let mut sender = f.udp();
    let receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);

    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    sender
        .set_policy(Box::new(move |_: &mut PathCollection| {
            counter.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();

    assert_eq!(send_to(&mut sender, b"hello", receiver_addr, f.ia()).unwrap(), 5);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn test_socket_sendto_policy_removes_all_paths() {
    let f = Fixture::new();
    let mut sender = f.udp();
    let receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);

    sender.set_policy(Box::new(|paths: &mut PathCollection| paths.retain(|_| false))).unwrap();

    assert_eq!(send_to(&mut sender, b"hello", receiver_addr, f.ia()).unwrap_err(), Error::NoPaths);
}

// The policy is applied when the paths are fetched, so it counts the fetches.
fn count_policy_calls(sock: &mut Socket) -> Arc<AtomicUsize> {
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    sock.set_policy(Box::new(move |_: &mut PathCollection| {
        counter.fetch_add(1, Ordering::SeqCst);
    }))
    .unwrap();
    calls
}

#[test]
fn test_socket_sendto_fetches_the_paths_once() {
    let f = Fixture::new();
    let mut sender = f.udp();
    let receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);

    let calls = count_policy_calls(&mut sender);
    for _ in 0..3 {
        assert_eq!(send_to(&mut sender, b"hello", receiver_addr, f.ia()).unwrap(), 5);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[test]
fn test_socket_policy_drops_the_cached_paths() {
    let f = Fixture::new();
    let mut sender = f.udp();
    let receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);

    let calls = count_policy_calls(&mut sender);
    assert_eq!(send_to(&mut sender, b"hello", receiver_addr, f.ia()).unwrap(), 5);

    // Setting a policy again drops the cached paths, which are then fetched with it
    let counter = calls.clone();
    sender
        .set_policy(Box::new(move |_: &mut PathCollection| {
            counter.fetch_add(1, Ordering::SeqCst);
        }))
        .unwrap();
    assert_eq!(send_to(&mut sender, b"hello", receiver_addr, f.ia()).unwrap(), 5);
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn test_socket_udp_round_trip() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let sender_addr = bound_address(&sender);
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    assert_eq!(send_to(&mut sender, b"hello", receiver_addr, f.ia()).unwrap(), 5);

    let mut buf = [0u8; 16];
    let mut path = Path::for_receiving();
    let mut bufs = [IoSliceMut::new(&mut buf)];
    let msg = receiver.recv_msg(&mut bufs, None, 0, Some(&mut path)).unwrap();
    assert_eq!(msg.len, 5);
    assert_eq!(&buf[..5], b"hello");
    assert!(msg.src.is_ipv4());
    assert_eq!(msg.src.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(msg.src.port(), sender_addr.port());
    assert_eq!(msg.src_ia, f.ia());
    assert_eq!(path.path_type, PathType::Empty);
}

#[test]
fn test_socket_empty_payload() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    assert_eq!(send_to(&mut sender, b"", receiver_addr, f.ia()).unwrap(), 0);

    let mut buf = [0u8; 16];
    assert_eq!(recv_ok(&mut receiver, &mut buf).len, 0);
}

#[test]
fn test_socket_receive_is_truncated_to_the_buffer() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    assert_eq!(send_to(&mut sender, b"0123456789", receiver_addr, f.ia()).unwrap(), 10);

    let mut buf = [0u8; 4];
    assert_eq!(recv_ok(&mut receiver, &mut buf).len, 4);
    assert_eq!(&buf, b"0123");
}

#[test]
fn test_socket_receive_into_several_buffers() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    assert_eq!(send_to(&mut sender, b"0123456789", receiver_addr, f.ia()).unwrap(), 10);

    let (mut a, mut b, mut c) = ([0u8; 3], [0u8; 4], [0u8; 8]);
    let mut bufs = [IoSliceMut::new(&mut a), IoSliceMut::new(&mut b), IoSliceMut::new(&mut c)];
    assert_eq!(receiver.recv_msg(&mut bufs, None, 0, None).unwrap().len, 10);
    assert_eq!(&a, b"012");
    assert_eq!(&b, b"3456");
    assert_eq!(&c[..3], b"789");
}

// Longer than the head buffer of a receive, so the data continues in the buffers of the caller.
const LONG_DATA_LEN: usize = 3000;

fn long_data() -> Vec<u8> {
    (0..LONG_DATA_LEN).map(|i| (i % 251) as u8).collect()
}

// A packet that is much longer than the buffer is truncated, not dropped.
#[test]
fn test_socket_receive_truncates_a_long_packet() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    let data = long_data();
    assert_eq!(send_to(&mut sender, &data, receiver_addr, f.ia()).unwrap(), data.len());

    let mut buf = [0u8; 16];
    let msg = recv_ok(&mut receiver, &mut buf);
    assert_eq!(msg.len, buf.len());
    assert_eq!(buf, data[..16]);
    assert_ne!(msg.msg_flags & libc::MSG_TRUNC, 0);
}

// The buffers are parts of one array, so the data that is received in them can be compared at once.
fn receive_long_data_into_buffers(f: &Fixture, buffer_lens: &[usize], expected_len: usize, expected_truncated: bool) {
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    let data = long_data();
    assert_eq!(send_to(&mut sender, &data, receiver_addr, f.ia()).unwrap(), data.len());

    let mut buf = vec![0u8; LONG_DATA_LEN + 100];
    let mut rest: &mut [u8] = &mut buf;
    let mut bufs = Vec::new();
    for &len in buffer_lens {
        let (part, tail) = std::mem::take(&mut rest).split_at_mut(len);
        bufs.push(IoSliceMut::new(part));
        rest = tail;
    }
    let msg = receiver.recv_msg(&mut bufs, None, 0, None).unwrap();
    drop(bufs);
    assert_eq!(msg.len, expected_len);
    assert_eq!(buf[..expected_len], data[..expected_len]);
    assert_eq!(msg.msg_flags & libc::MSG_TRUNC != 0, expected_truncated);
}

#[test]
fn test_socket_receive_long_packet_into_several_buffers() {
    let f = Fixture::new();
    receive_long_data_into_buffers(&f, &[7, 0, 1000, LONG_DATA_LEN + 100 - 1007], LONG_DATA_LEN, false);
}

#[test]
fn test_socket_receive_truncates_several_buffers() {
    let f = Fixture::new();
    receive_long_data_into_buffers(&f, &[7, 1000, 993], 2000, true);
}

#[test]
fn test_socket_receive_too_many_buffers() {
    let f = Fixture::new();
    let mut receiver = f.bound_udp();
    let mut bufs: Vec<IoSliceMut<'_>> = (0..IOV_MAX + 1).map(|_| IoSliceMut::new(&mut [])).collect();
    assert_eq!(receiver.recv_msg(&mut bufs, None, libc::MSG_DONTWAIT, None).unwrap_err(), Error::MsgTooLarge);
}

#[test]
fn test_socket_receive_without_data_would_block() {
    let f = Fixture::new();
    let mut sock = f.bound_udp();

    let mut buf = [0u8; 4];
    assert_eq!(recv(&mut sock, &mut buf, libc::MSG_DONTWAIT).unwrap_err(), Error::WouldBlock);

    set_receive_timeout(&mut sock, 50);
    assert_eq!(recv(&mut sock, &mut buf, 0).unwrap_err(), Error::WouldBlock);
}

#[test]
fn test_socket_connected_round_trip() {
    let f = Fixture::new();
    let mut client = f.bound_udp();
    let client_addr = bound_address(&client);
    let mut server = f.bound_udp();
    let server_addr = bound_address(&server);
    set_receive_timeout(&mut client, 1000);
    set_receive_timeout(&mut server, 1000);

    client.connect(server_addr, f.ia()).unwrap();
    server.connect(client_addr, f.ia()).unwrap();

    let mut buf = [0u8; 16];
    assert_eq!(client.send_msg(b"ping", Dest::Connected, Ia(0), None, 0).unwrap(), 4);
    assert_eq!(recv_ok(&mut server, &mut buf).len, 4);
    assert_eq!(&buf[..4], b"ping");

    assert_eq!(server.send_msg(b"pong", Dest::Connected, Ia(0), None, 0).unwrap(), 4);
    assert_eq!(recv_ok(&mut client, &mut buf).len, 4);
    assert_eq!(&buf[..4], b"pong");
}

#[test]
fn test_socket_connected_ignores_other_senders() {
    let f = Fixture::new();
    let mut peer = f.bound_udp();
    let peer_addr = bound_address(&peer);
    let mut stranger = f.bound_udp();
    let mut server = f.bound_udp();
    let server_addr = bound_address(&server);
    set_receive_timeout(&mut server, 1000);

    server.connect(peer_addr, f.ia()).unwrap();

    // The stranger's packet arrives first but must be skipped.
    assert_eq!(send_to(&mut stranger, b"stranger", server_addr, f.ia()).unwrap(), 8);
    assert_eq!(send_to(&mut peer, b"peer", server_addr, f.ia()).unwrap(), 4);

    let mut buf = [0u8; 16];
    assert_eq!(recv_ok(&mut server, &mut buf).len, 4);
    assert_eq!(&buf[..4], b"peer");
}

#[test]
fn test_socket_scmp_echo_round_trip() {
    let f = Fixture::new();
    let mut sender = f.scmp();
    let mut receiver = f.scmp();
    bind_loopback(&mut sender);
    bind_loopback(&mut receiver);
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    let data = vec![1u8, 2, 3];
    let echo = ScmpEcho { kind: ScmpType::ECHO_REQUEST, id: 7, seqno: 3, data: &data };
    let mut request = vec![0u8; echo.len()];
    echo.serialize(&mut request).unwrap();

    assert_eq!(send_to(&mut sender, &request, receiver_addr, f.ia()).unwrap(), request.len());

    let mut buf = [0u8; 32];
    let msg = recv_ok(&mut receiver, &mut buf);
    assert_eq!(msg.len, request.len());

    let received = ScmpEcho::deserialize(&buf[..request.len()]).unwrap();
    assert_eq!(received.kind, ScmpType::ECHO_REQUEST);
    assert_eq!(received.id, 7);
    assert_eq!(received.seqno, 3);
    assert_eq!(received.data, data);

    // SCMP has no ports.
    assert_eq!(msg.src.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    assert_eq!(msg.src.port(), 0);
}

type ErrorRecord = Arc<Mutex<Vec<(ScmpType, u8, usize)>>>;

fn record_errors(sock: &mut Socket) -> ErrorRecord {
    let record: ErrorRecord = Arc::new(Mutex::new(Vec::new()));
    let r = record.clone();
    sock.set_scmp_error_handler(Some(Box::new(move |e: &ScmpError| {
        r.lock().unwrap().push((e.kind, e.code, e.packet.len()));
    })));
    record
}

// The automated version of the scmp_error and scmp_error_generator examples.
#[test]
fn test_socket_scmp_error_calls_the_callback() {
    let f = Fixture::new();
    let mut generator = f.scmp();
    let mut sock = f.udp();
    bind_loopback(&mut generator);
    bind_loopback(&mut sock);
    let sock_addr = bound_address(&sock);
    set_receive_timeout(&mut sock, 100);

    let record = record_errors(&mut sock);

    // Destination unreachable, code 4 (port unreachable), with two bytes of the offending packet.
    let error = [0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb];
    assert_eq!(send_to(&mut generator, &error, sock_addr, f.ia()).unwrap(), error.len());

    // The error is not returned as data.
    let mut buf = [0u8; 16];
    assert_eq!(recv(&mut sock, &mut buf, 0).unwrap_err(), Error::WouldBlock);

    assert_eq!(*record.lock().unwrap(), vec![(ScmpType::DESTINATION_UNREACHABLE, 4, 2)]);
}

fn external_interface_down(ia: Ia, interface: u64) -> Vec<u8> {
    let error = ScmpError {
        kind: ScmpType::EXTERNAL_INTERFACE_DOWN,
        code: 0,
        info: ScmpErrorInfo::ExternalInterfaceDown { ia, interface },
        packet: &[],
    };
    let mut message = vec![0u8; error.len()];
    error.serialize(&mut message).unwrap();
    message
}

#[test]
fn test_socket_scmp_error_with_small_buffer() {
    let f = Fixture::new();
    let mut generator = f.scmp();
    let mut sock = f.udp();
    bind_loopback(&mut generator);
    bind_loopback(&mut sock);
    let sock_addr = bound_address(&sock);
    set_receive_timeout(&mut sock, 100);

    let record = record_errors(&mut sock);

    let message = external_interface_down(f.ia(), 5);
    assert_eq!(send_to(&mut generator, &message, sock_addr, f.ia()).unwrap(), message.len());

    // The buffer is smaller than the error message
    let mut buf = [0u8; 4];
    assert_eq!(recv(&mut sock, &mut buf, 0).unwrap_err(), Error::WouldBlock);

    let record = record.lock().unwrap();
    assert_eq!(record.len(), 1);
    assert_eq!(record[0].0, ScmpType::EXTERNAL_INTERFACE_DOWN);
}

#[test]
fn test_socket_invalid_scmp_error_is_ignored() {
    let f = Fixture::new();
    let mut generator = f.scmp();
    let mut sock = f.udp();
    bind_loopback(&mut generator);
    bind_loopback(&mut sock);
    let sock_addr = bound_address(&sock);
    set_receive_timeout(&mut sock, 100);

    let record = record_errors(&mut sock);

    // Type 3 is not defined, and the second message is too short for its type.
    let unknown_type = [0x03u8, 0, 0, 0, 0, 0, 0, 0];
    let too_short = [0x01u8, 0x04, 0x00, 0x00];
    for error in [&unknown_type[..], &too_short[..]] {
        assert_eq!(send_to(&mut generator, error, sock_addr, f.ia()).unwrap(), error.len());
        let mut buf = [0u8; 16];
        assert_eq!(recv(&mut sock, &mut buf, 0).unwrap_err(), Error::WouldBlock);
    }

    assert!(record.lock().unwrap().is_empty());
}

#[test]
fn test_socket_scmp_informational_message_is_not_an_error() {
    let f = Fixture::new();
    let mut generator = f.scmp();
    let mut sock = f.udp();
    bind_loopback(&mut generator);
    bind_loopback(&mut sock);
    let sock_addr = bound_address(&sock);
    set_receive_timeout(&mut sock, 100);

    let record = record_errors(&mut sock);

    // An echo request is neither an error nor UDP, so a UDP socket skips it.
    let echo = [0x80u8, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01];
    assert_eq!(send_to(&mut generator, &echo, sock_addr, f.ia()).unwrap(), echo.len());

    let mut buf = [0u8; 16];
    assert_eq!(recv(&mut sock, &mut buf, 0).unwrap_err(), Error::WouldBlock);
    assert!(record.lock().unwrap().is_empty());
}

// Builds a path of two hop fields, from this AS through interface 11 to a neighbor entered through interface 12.
fn two_hop_path(next_hop: SocketAddr, ia: Ia) -> Path {
    let header = PathHeader {
        meta: MetaHdr { curr_inf: 0, curr_hf: 0, seg_len: [2, 0, 0] },
        info_fields: vec![InfoField { cons_dir: true, ..Default::default() }],
        hop_fields: vec![
            HopField { exp_time: 63, cons_egress: 11, ..Default::default() },
            HopField { exp_time: 63, cons_ingress: 12, ..Default::default() },
        ],
    };
    let mut path = Path::new(ia, ia, PathType::Scion, header.serialize());
    path.underlay_next_hop = Some(next_hop);
    path
}

// A traceroute as the command does it, with a socket that plays the border router.
#[test]
fn test_socket_traceroute_with_router_alert() {
    let f = Fixture::new();
    let mut tracer = f.scmp();
    let mut router = f.scmp();
    bind_loopback(&mut tracer);
    bind_loopback(&mut router);
    let tracer_addr = bound_address(&tracer);
    let router_addr = bound_address(&router);
    set_receive_timeout(&mut tracer, 1000);
    set_receive_timeout(&mut router, 1000);

    let ia = f.ia();
    let mut path = two_hop_path(router_addr, ia);
    let mut received_path = Path::for_receiving();

    for interface_index in 0..2usize {
        // Request, the router alert is set for one interface
        path.set_router_alert(interface_index).unwrap();
        let request = ScmpTraceroute {
            kind: ScmpType::TRACEROUTE_REQUEST,
            id: tracer_addr.port(),
            seqno: interface_index as u16,
            ia: Ia(0),
            interface: 0,
        };
        let mut buf = [0u8; 24];
        request.serialize(&mut buf).unwrap();
        assert_eq!(
            tracer.send_msg(&buf, Dest::Addr(router_addr), ia, Some(&path), 0).unwrap(),
            buf.len()
        );

        // The router sees the request and the path with the flag
        let mut bufs = [IoSliceMut::new(&mut buf)];
        let msg = router.recv_msg(&mut bufs, None, 0, Some(&mut received_path)).unwrap();
        assert_eq!(msg.len, buf.len());
        let received = ScmpTraceroute::deserialize(&buf).unwrap();
        assert_eq!(received.kind, ScmpType::TRACEROUTE_REQUEST);
        assert_eq!(received.id, tracer_addr.port());
        assert_eq!(usize::from(received.seqno), interface_index);

        let header = PathHeader::deserialize(&received_path.raw).unwrap();
        let (first, second) = (header.hop_fields[0], header.hop_fields[1]);
        // Interface 11 is left through the egress interface of the first hop field, 12 is entered through the
        // ingress interface of the second one.
        assert_eq!(first.egress_router_alert, interface_index == 0);
        assert!(!first.ingress_router_alert);
        assert_eq!(second.ingress_router_alert, interface_index == 1);
        assert!(!second.egress_router_alert);

        // The router answers, the socket accepts the reply although it does not come from the destination
        let reply = ScmpTraceroute {
            kind: ScmpType::TRACEROUTE_REPLY,
            id: received.id,
            seqno: received.seqno,
            ia,
            interface: if interface_index == 0 { 11 } else { 12 },
        };
        reply.serialize(&mut buf).unwrap();
        assert_eq!(send_to(&mut router, &buf, tracer_addr, ia).unwrap(), buf.len());

        let msg = recv_ok(&mut tracer, &mut buf);
        assert_eq!(msg.len, buf.len());
        let received = ScmpTraceroute::deserialize(&buf).unwrap();
        assert_eq!(received.kind, ScmpType::TRACEROUTE_REPLY);
        assert_eq!(usize::from(received.seqno), interface_index);
        assert_eq!(received.ia, ia);
        assert_eq!(received.interface, if interface_index == 0 { 11 } else { 12 });
        assert_eq!(msg.src.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
}

// The buffers of a message are sent from where they are, in one packet.
#[test]
fn test_socket_sendmsg_gathers_the_buffers() {
    let f = Fixture::new();
    let mut sender = f.udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    let bufs = [IoSlice::new(b"he"), IoSlice::new(b""), IoSlice::new(b"llo")];
    assert_eq!(sender.send_msg_vectored(&bufs, Dest::Addr(receiver_addr), f.ia(), None, 0).unwrap(), 5);

    let mut buf = [0u8; 16];
    assert_eq!(recv_ok(&mut receiver, &mut buf).len, 5);
    assert_eq!(&buf[..5], b"hello");
}

#[test]
fn test_socket_sendmsg_too_many_buffers() {
    let f = Fixture::new();
    let mut sender = f.udp();
    // More buffers than a message can have
    let bufs = [IoSlice::new(b""); IOV_MAX + 1];
    assert_eq!(
        sender.send_msg_vectored(&bufs, Dest::Addr(loopback_addr(30000)), f.ia(), None, 0).unwrap_err(),
        Error::MsgTooLarge
    );
}

fn recv_with_control(sock: &mut Socket, buf: &mut [u8], control: &mut [u8]) -> RecvMsg {
    let mut bufs = [IoSliceMut::new(buf)];
    sock.recv_msg(&mut bufs, Some(control), 0, None).unwrap()
}

#[test]
fn test_socket_receive_no_control_messages() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    assert_eq!(send_to(&mut sender, b"x", receiver_addr, f.ia()).unwrap(), 1);

    let mut buf = [0u8; 16];
    let mut control = ControlBuffer::new();
    let msg = recv_with_control(&mut receiver, &mut buf, &mut control.0[..cmsg_space(SCM_TIMESTAMPING_LEN)]);
    assert_eq!(msg.len, 1);
    assert_eq!(msg.controllen, 0);
}

#[test]
fn test_socket_receive_error_queue() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut sender, 1000);

    let timestamping = (libc::SOF_TIMESTAMPING_TX_SOFTWARE | libc::SOF_TIMESTAMPING_SOFTWARE) as i32;
    sender.set_opt(libc::SOL_SOCKET, SO_TIMESTAMPING, &timestamping.to_ne_bytes()).unwrap();

    assert_eq!(send_to(&mut sender, b"x", receiver_addr, f.ia()).unwrap(), 1);

    // The buffer has room for the timestamp only, the error message that comes with it is cut off.
    let mut control = ControlBuffer::new();
    let (n, controllen) =
        sender.recv_error_queue(&mut control.0[..cmsg_space(SCM_TIMESTAMPING_LEN)], libc::MSG_ERRQUEUE).unwrap();
    assert_eq!(n, 0);

    let found = cmsgs(&control.0[..controllen])
        .find(|(_, _, c)| c.level == libc::SOL_SOCKET && c.ty == SCM_TIMESTAMPING)
        .expect("no SCM_TIMESTAMPING control message");
    let ts = found.2.data;
    assert!(ts.len() >= SCM_TIMESTAMPING_LEN);
    // SAFETY: the data holds at least one timespec.
    let first: libc::timespec = unsafe { std::ptr::read_unaligned(ts.as_ptr() as *const libc::timespec) };
    assert!(first.tv_sec > 0);
}

fn receive_with_control_messages(f: &Fixture, timestamping: u32, control: &mut [u8]) -> (RecvMsg, usize) {
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    set_receive_timeout(&mut receiver, 1000);
    let receiver_addr = bound_address(&receiver);

    // The underlying socket returns the destination address of the packet in a control message.
    receiver.set_opt(libc::IPPROTO_IP, libc::IP_PKTINFO, &1i32.to_ne_bytes()).unwrap();
    if timestamping != 0 {
        receiver.set_opt(libc::SOL_SOCKET, SO_TIMESTAMPING, &(timestamping as i32).to_ne_bytes()).unwrap();
        wait_for_kernel_timestamping();
    }

    assert_eq!(send_to(&mut sender, b"x", receiver_addr, f.ia()).unwrap(), 1);

    let mut buf = [0u8; 16];
    let msg = recv_with_control(&mut receiver, &mut buf, control);
    assert_eq!(msg.len, 1);
    let controllen = msg.controllen;
    (msg, controllen)
}

#[test]
fn test_socket_receive_drops_control_messages() {
    let f = Fixture::new();
    let mut control = ControlBuffer::new();
    let (_, controllen) = receive_with_control_messages(&f, 0, &mut control.0);
    assert_eq!(controllen, 0);
}

#[test]
fn test_socket_receive_keeps_the_timestamps() {
    let f = Fixture::new();
    let mut control = ControlBuffer::new();
    let (_, controllen) = receive_with_control_messages(
        &f,
        libc::SOF_TIMESTAMPING_SOFTWARE | libc::SOF_TIMESTAMPING_RX_SOFTWARE,
        &mut control.0,
    );

    // The timestamps are the only control message that remains.
    assert_eq!(controllen, cmsg_space(SCM_TIMESTAMPING_LEN));
    let messages: Vec<_> = cmsgs(&control.0[..controllen]).collect();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].2.level, libc::SOL_SOCKET);
    assert_eq!(messages[0].2.ty, SCM_TIMESTAMPING);
}

#[test]
fn test_socket_receive_empty_error_queue() {
    let f = Fixture::new();
    let sock = f.bound_udp();

    let mut control = ControlBuffer::new();
    assert_eq!(
        sock.recv_error_queue(&mut control.0[..cmsg_space(SCM_TIMESTAMPING_LEN)], libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT)
            .unwrap_err(),
        Error::WouldBlock
    );
}

fn count_open_file_descriptors() -> usize {
    // SAFETY: fcntl with F_GETFD has no side effects.
    (0..1024).filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } != -1).count()
}

#[test]
fn test_socket_creation_failure_does_not_leak_the_descriptor() {
    let _f = Fixture::new();

    // Without a border router, Socket::new fails after it has created the underlying socket.
    let network = Network::new(Arc::new(topology_with_border_routers(Vec::new())));

    // Other tests of the library may open and close descriptors at the same time, so the creation is repeated: a
    // leak of one descriptor per attempt would be far above the noise.
    let open_before = count_open_file_descriptors();
    for _ in 0..200 {
        assert_eq!(
            Socket::new(libc::AF_INET, SOCK_DGRAM, 17, Some(network.clone())).unwrap_err(),
            Error::TopologyInvalid
        );
    }
    assert!(count_open_file_descriptors() < open_before + 100);
}

// A SCION packet with an empty path, a UDP next header and a 3 byte payload.
#[rustfmt::skip]
const WELL_FORMED_PACKET: [u8; 39] = [
    0x00, 0x00, 0x00, 0x01, 0x11, 0x09, 0x00, 0x03,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x01, 0xff, 0x00, 0x00, 0x00, 0x01, 0x21,
    0x00, 0x02, 0xff, 0x00, 0x00, 0x00, 0x02, 0x21,
    0x7f, 0x00, 0x00, 0x01, 0x7f, 0x00, 0x00, 0x01,
    0x61, 0x62, 0x63,
];

const WELL_FORMED_HDR_LEN: usize = 36;

// Sends raw bytes to the underlying socket, as any host that can reach the port could.
fn inject_packet(to: SocketAddr, packet: &[u8]) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(socket.send_to(packet, to).unwrap(), packet.len());
}

// Receives a raw packet from the underlying socket of a SCION socket.
fn recv_raw(sock: &Socket, packet: &mut [u8]) -> usize {
    // SAFETY: packet is a valid buffer of its length.
    let length = unsafe { libc::recv(sock.fd, packet.as_mut_ptr() as *mut libc::c_void, packet.len(), 0) };
    assert!(length >= 0);
    length as usize
}

// Adds the message of a raw packet, with its checksum, to the checksum. The result is 0 if the checksum is correct.
fn verify_checksum(buf: &[u8]) -> u16 {
    let packet = Packet::deserialize(buf).unwrap();
    assert_eq!(buf.len(), packet.len());
    let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), packet.next_hdr);
    checksum.add(packet.payload);
    checksum.finish()
}

// Sets the checksum of a raw packet that a test changed, so that only the change makes it invalid.
fn refresh_checksum(buf: &mut [u8]) {
    let packet = Packet::deserialize(buf).unwrap();
    let offset = packet.hdr_len() + if packet.next_hdr == Proto::Udp as u8 { 6 } else { 2 };
    buf[offset..offset + 2].fill(0);
    let packet = Packet::deserialize(buf).unwrap();
    let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), packet.next_hdr);
    checksum.add(packet.payload);
    let value = checksum.finish();
    buf[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

#[test]
fn test_socket_connected_ignores_other_ases() {
    let f = Fixture::new();
    let mut peer = f.bound_udp();
    let mut receiver = f.bound_udp();
    let peer_addr = bound_address(&peer);
    let receiver_addr = bound_address(&receiver);
    let local_ia = f.ia();
    set_receive_timeout(&mut receiver, 100);
    receiver.connect(peer_addr, local_ia).unwrap();

    // Capture a valid packet so that only the source IA differs in the rejected packet.
    assert_eq!(send_to(&mut peer, b"peer", receiver_addr, local_ia).unwrap(), 4);
    let mut packet = [0u8; 128];
    let length = recv_raw(&receiver, &mut packet);
    assert!(length >= WELL_FORMED_HDR_LEN);
    let src_ia_offset = crate::data_plane::packet::CMN_HDR_LEN + crate::ia::IA_BYTES;
    packet[src_ia_offset..src_ia_offset + 8].copy_from_slice(&(local_ia.0 + 1).to_be_bytes());
    refresh_checksum(&mut packet[..length]);
    inject_packet(receiver_addr, &packet[..length]);

    assert_eq!(send_to(&mut peer, b"peer", receiver_addr, local_ia).unwrap(), 4);
    let mut buf = [0u8; 16];
    let msg = recv_ok(&mut receiver, &mut buf);
    assert_eq!(msg.len, 4);
    assert_eq!(msg.src_ia, local_ia);
    assert_eq!(&buf[..4], b"peer");
    assert_eq!(recv(&mut receiver, &mut buf, libc::MSG_DONTWAIT).unwrap_err(), Error::WouldBlock);
}

#[test]
fn test_socket_peek_skips_ignored_packets() {
    let f = Fixture::new();
    let mut peer = f.bound_udp();
    let mut stranger = f.bound_udp();
    let mut generator = f.scmp();
    bind_loopback(&mut generator);
    let mut receiver = f.bound_udp();
    let peer_addr = bound_address(&peer);
    let receiver_addr = bound_address(&receiver);
    let local_ia = f.ia();
    set_receive_timeout(&mut receiver, 100);
    receiver.connect(peer_addr, local_ia).unwrap();
    let record = record_errors(&mut receiver);

    // A malformed packet, a packet from another sender and an SCMP error are ignored.
    inject_packet(receiver_addr, &WELL_FORMED_PACKET[..5]);
    assert_eq!(send_to(&mut stranger, b"other", receiver_addr, local_ia).unwrap(), 5);
    // A destination unreachable error with a 2 byte quoted packet.
    let error = [0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb];
    assert_eq!(send_to(&mut generator, &error, receiver_addr, local_ia).unwrap(), error.len());
    assert_eq!(send_to(&mut peer, b"peer", receiver_addr, local_ia).unwrap(), 4);

    // Peeking skips the ignored packets and leaves the packet of the peer queued.
    let mut buf = [0u8; 16];
    assert_eq!(recv(&mut receiver, &mut buf, libc::MSG_PEEK | libc::MSG_DONTWAIT).unwrap().len, 4);
    assert_eq!(&buf[..4], b"peer");
    assert_eq!(recv(&mut receiver, &mut buf, libc::MSG_PEEK).unwrap().len, 4);
    assert_eq!(&buf[..4], b"peer");
    assert_eq!(recv(&mut receiver, &mut buf, 0).unwrap().len, 4);
    assert_eq!(&buf[..4], b"peer");
    assert_eq!(record.lock().unwrap().len(), 1);

    // Peeking at only ignored packets consumes them.
    inject_packet(receiver_addr, &WELL_FORMED_PACKET[..5]);
    assert_eq!(send_to(&mut generator, &error, receiver_addr, local_ia).unwrap(), error.len());
    assert_eq!(recv(&mut receiver, &mut buf, libc::MSG_PEEK).unwrap_err(), Error::WouldBlock);
    assert_eq!(recv(&mut receiver, &mut buf, libc::MSG_DONTWAIT).unwrap_err(), Error::WouldBlock);
    assert_eq!(record.lock().unwrap().len(), 2);
}

#[test]
fn test_socket_receive_skips_malformed_packets() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 100);

    // Shorter than the common header.
    inject_packet(receiver_addr, &WELL_FORMED_PACKET[..5]);

    // The address header is cut off.
    inject_packet(receiver_addr, &WELL_FORMED_PACKET[..27]);

    // The payload is shorter than announced.
    inject_packet(receiver_addr, &WELL_FORMED_PACKET[..WELL_FORMED_PACKET.len() - 1]);

    // The hdr_len is shorter than the headers.
    let mut bad_hdr_len = WELL_FORMED_PACKET;
    bad_hdr_len[5] = ((WELL_FORMED_HDR_LEN - 4) / 4) as u8;
    inject_packet(receiver_addr, &bad_hdr_len);

    // An empty path with a path header.
    let mut extra_path_header = Vec::new();
    extra_path_header.extend_from_slice(&WELL_FORMED_PACKET[..WELL_FORMED_HDR_LEN]);
    extra_path_header[5] = ((WELL_FORMED_HDR_LEN + 4) / 4) as u8;
    extra_path_header.extend_from_slice(&[0xff; 4]);
    extra_path_header.extend_from_slice(b"abc");
    inject_packet(receiver_addr, &extra_path_header);

    // All of them are skipped.
    let mut buf = [0u8; 16];
    assert_eq!(recv(&mut receiver, &mut buf, 0).unwrap_err(), Error::WouldBlock);

    // The socket keeps working.
    assert_eq!(send_to(&mut sender, b"ok", receiver_addr, f.ia()).unwrap(), 2);
    assert_eq!(recv_ok(&mut receiver, &mut buf).len, 2);
    assert_eq!(&buf[..2], b"ok");
}

// Captures a packet from a sender to a receiver at the underlying socket of the receiver.
fn capture_packet(sender: &mut Socket, receiver: &Socket, data: &[u8], dst_ia: Ia, packet: &mut [u8]) -> usize {
    assert_eq!(send_to(sender, data, bound_address(receiver), dst_ia).unwrap(), data.len());
    let length = recv_raw(receiver, packet);
    assert!(length >= WELL_FORMED_HDR_LEN);
    length
}

// Injects changed packets, then sends a valid one, which is the only one that is received.
fn assert_only_valid_packet_received(sender: &mut Socket, receiver: &mut Socket, local_ia: Ia) {
    assert_eq!(send_to(sender, b"ok", bound_address(receiver), local_ia).unwrap(), 2);
    let mut buf = [0u8; 16];
    assert_eq!(recv_ok(receiver, &mut buf).len, 2);
    assert_eq!(&buf[..2], b"ok");
    assert_eq!(recv(receiver, &mut buf, libc::MSG_DONTWAIT).unwrap_err(), Error::WouldBlock);
}

#[test]
fn test_socket_udp_checksum_is_sent() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    set_receive_timeout(&mut receiver, 1000);

    // Odd and even lengths
    for data in [&b""[..], b"a", b"hello", b"hello!"] {
        let mut packet = [0u8; 128];
        let length = capture_packet(&mut sender, &receiver, data, f.ia(), &mut packet);
        assert_eq!(verify_checksum(&packet[..length]), 0);
    }
}

#[test]
fn test_socket_udp_checksum_of_several_buffers() {
    let f = Fixture::new();
    let mut sender = f.udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    let bufs = [IoSlice::new(b"hel"), IoSlice::new(b"lo!")];
    assert_eq!(sender.send_msg_vectored(&bufs, Dest::Addr(receiver_addr), f.ia(), None, 0).unwrap(), 6);

    let mut packet = [0u8; 128];
    let length = recv_raw(&receiver, &mut packet);
    assert!(length > 0);
    assert_eq!(verify_checksum(&packet[..length]), 0);
}

// The checksum of an SCMP message is in the buffers of the caller, which are not changed. The header of the message
// can be split over them.
#[test]
fn test_socket_scmp_checksum_is_sent() {
    let f = Fixture::new();
    let mut sender = f.scmp();
    let mut receiver = f.scmp();
    bind_loopback(&mut sender);
    bind_loopback(&mut receiver);
    let receiver_addr = bound_address(&receiver);
    set_receive_timeout(&mut receiver, 1000);

    let data = [1u8, 2, 3];
    let echo = ScmpEcho { kind: ScmpType::ECHO_REQUEST, id: 7, seqno: 3, data: &data };
    let mut request = vec![0u8; echo.len()];
    echo.serialize(&mut request).unwrap();
    request[2] = 0xde;
    request[3] = 0xad;
    let original = request.clone();

    let bufs = [
        IoSlice::new(&request[..1]),
        IoSlice::new(&request[1..1]),
        IoSlice::new(&request[1..3]),
        IoSlice::new(&request[3..]),
    ];
    assert_eq!(
        sender.send_msg_vectored(&bufs, Dest::Addr(receiver_addr), f.ia(), None, 0).unwrap(),
        request.len()
    );
    assert_eq!(request, original);

    let mut packet = [0u8; 128];
    let length = recv_raw(&receiver, &mut packet);
    assert!(length > request.len());
    assert_eq!(verify_checksum(&packet[..length]), 0);

    // Only the checksum differs from the message of the caller
    let message = &packet[length - request.len()..length];
    assert_eq!(message[..2], request[..2]);
    assert_eq!(message[4..], request[4..]);
}

#[test]
fn test_socket_scmp_message_shorter_than_header() {
    let f = Fixture::new();
    let mut sender = f.scmp();
    let mut receiver = f.scmp();
    bind_loopback(&mut receiver);
    let message = [0x80u8, 0x00, 0x00];
    assert_eq!(
        send_to(&mut sender, &message, bound_address(&receiver), f.ia()).unwrap_err(),
        Error::PacketFieldInvalid
    );
}

#[test]
fn test_socket_ignores_wrong_checksums() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    let local_ia = f.ia();
    set_receive_timeout(&mut receiver, 1000);

    let mut packet = [0u8; 128];
    let length = capture_packet(&mut sender, &receiver, b"data", local_ia, &mut packet);
    let packet = &packet[..length];

    // A changed byte of the data
    let mut changed = packet.to_vec();
    changed[length - 1] ^= 0x01;
    inject_packet(receiver_addr, &changed);

    // No checksum, as earlier versions sent. It is in the UDP header, before the 4 bytes of data.
    let mut changed = packet.to_vec();
    let offset = length - 4 - UDP_HDR_LEN + 6;
    changed[offset..offset + 2].fill(0);
    inject_packet(receiver_addr, &changed);

    assert_only_valid_packet_received(&mut sender, &mut receiver, local_ia);
}

// An SCMP error with a wrong checksum does not reach the handler.
#[test]
fn test_socket_ignores_wrong_scmp_checksums() {
    let f = Fixture::new();
    let mut generator = f.scmp();
    let mut sock = f.udp();
    bind_loopback(&mut generator);
    bind_loopback(&mut sock);
    let sock_addr = bound_address(&sock);
    set_receive_timeout(&mut sock, 1000);

    let record = record_errors(&mut sock);

    let error = [0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xaa, 0xbb];
    assert_eq!(send_to(&mut generator, &error, sock_addr, f.ia()).unwrap(), error.len());
    let mut packet = [0u8; 128];
    let length = recv_raw(&sock, &mut packet);
    assert!(length > 0);
    packet[length - 1] ^= 0x01;
    inject_packet(sock_addr, &packet[..length]);

    let mut buf = [0u8; 16];
    assert_eq!(recv(&mut sock, &mut buf, libc::MSG_DONTWAIT).unwrap_err(), Error::WouldBlock);
    assert!(record.lock().unwrap().is_empty());
}

#[test]
fn test_socket_ignores_other_destination_ases() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    let local_ia = f.ia();
    set_receive_timeout(&mut receiver, 1000);

    let mut packet = [0u8; 128];
    let length = capture_packet(&mut sender, &receiver, b"data", local_ia, &mut packet);
    let dst_ia_offset = crate::data_plane::packet::CMN_HDR_LEN;
    packet[dst_ia_offset..dst_ia_offset + 8].copy_from_slice(&(local_ia.0 + 1).to_be_bytes());
    refresh_checksum(&mut packet[..length]);
    assert_eq!(verify_checksum(&packet[..length]), 0);
    inject_packet(receiver_addr, &packet[..length]);

    assert_only_valid_packet_received(&mut sender, &mut receiver, local_ia);
}

#[test]
fn test_socket_ignores_unknown_versions() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    let receiver_addr = bound_address(&receiver);
    let local_ia = f.ia();
    set_receive_timeout(&mut receiver, 1000);

    // The version is not covered by the checksum
    let mut packet = [0u8; 128];
    let length = capture_packet(&mut sender, &receiver, b"data", local_ia, &mut packet);
    packet[0] |= 0x10;
    inject_packet(receiver_addr, &packet[..length]);

    assert_only_valid_packet_received(&mut sender, &mut receiver, local_ia);
}

#[derive(Default)]
struct Recording {
    calls: usize,
    last_current: Option<usize>,
    last_chosen: Option<usize>,
    no_path: bool,
}

#[derive(Clone, Default)]
struct RecordingSelector(Arc<Mutex<Recording>>);

impl PathSelector for RecordingSelector {
    fn select(&mut self, paths: &PathCollection, current: Option<usize>) -> Option<usize> {
        let mut state = self.0.lock().unwrap();
        state.calls += 1;
        state.last_current = current;
        state.last_chosen = if state.no_path || paths.is_empty() { None } else { Some(0) };
        state.last_chosen
    }
}

impl RecordingSelector {
    fn no_path() -> RecordingSelector {
        let s = RecordingSelector::default();
        s.0.lock().unwrap().no_path = true;
        s
    }

    fn calls(&self) -> usize {
        self.0.lock().unwrap().calls
    }

    fn last_current(&self) -> Option<usize> {
        self.0.lock().unwrap().last_current
    }

    fn last_chosen(&self) -> Option<usize> {
        self.0.lock().unwrap().last_chosen
    }
}

// A client that is connected to a server in the local AS.
fn connect_to_server(f: &Fixture) -> (Socket, Socket, SocketAddr) {
    let mut client = f.udp();
    let mut server = f.bound_udp();
    let server_addr = bound_address(&server);
    set_receive_timeout(&mut server, 1000);

    client.connect(server_addr, f.ia()).unwrap();
    (client, server, server_addr)
}

fn send_connected(client: &mut Socket, data: &[u8]) -> Result<usize> {
    client.send_msg(data, Dest::Connected, Ia(0), None, 0)
}

fn assert_received(server: &mut Socket, message: &str) {
    let mut buf = [0u8; 16];
    assert_eq!(recv_ok(server, &mut buf).len, message.len());
    assert_eq!(&buf[..message.len()], message.as_bytes());
}

#[test]
fn test_socket_selector_is_asked_for_every_packet() {
    let f = Fixture::new();
    let (mut client, mut server, _) = connect_to_server(&f);

    let selector = RecordingSelector::default();
    client.set_selector(Box::new(selector.clone()));
    assert_eq!(selector.calls(), 0);

    assert_eq!(send_connected(&mut client, b"one").unwrap(), 3);
    assert_received(&mut server, "one");
    assert_eq!(selector.calls(), 1);
    assert_eq!(selector.last_current(), None);
    let first = selector.last_chosen();
    assert!(first.is_some());

    // The selector gets the path of the previous packet
    assert_eq!(send_connected(&mut client, b"two").unwrap(), 3);
    assert_received(&mut server, "two");
    assert_eq!(selector.calls(), 2);
    assert_eq!(selector.last_current(), first);
}

#[test]
fn test_socket_selector_without_a_path() {
    let f = Fixture::new();
    let (mut client, _server, _) = connect_to_server(&f);

    client.set_selector(Box::new(RecordingSelector::no_path()));
    assert_eq!(send_connected(&mut client, b"one").unwrap_err(), Error::NoPaths);
}

#[test]
fn test_socket_selector_before_the_connection() {
    let f = Fixture::new();
    let mut client = f.udp();
    let mut server = f.bound_udp();
    let server_addr = bound_address(&server);
    set_receive_timeout(&mut server, 1000);

    let selector = RecordingSelector::default();
    client.set_selector(Box::new(selector.clone()));
    client.connect(server_addr, f.ia()).unwrap();

    assert_eq!(send_connected(&mut client, b"one").unwrap(), 3);
    assert_received(&mut server, "one");
    assert_eq!(selector.calls(), 1);
}

#[test]
fn test_socket_scmp_error_marks_the_paths_as_down() {
    let f = Fixture::new();
    let mut generator = f.scmp();
    bind_loopback(&mut generator);
    let (mut client, _server, _) = connect_to_server(&f);
    let client_addr = bound_address(&client);
    set_receive_timeout(&mut client, 100);

    // The path of the local AS has no interfaces, so it gets some
    let ia = f.ia();
    let path = client.paths_mut().unwrap().get_mut(0).unwrap();
    assert!(path.metadata.is_none());
    path.metadata = Some(PathMetadata {
        interfaces: vec![PathInterface { ia, id: 4 }, PathInterface { ia, id: 5 }],
        ..Default::default()
    });
    assert!(!path.is_down());

    let message = external_interface_down(ia, 5);
    assert_eq!(send_to(&mut generator, &message, client_addr, ia).unwrap(), message.len());

    // There is no callback for SCMP errors, and the buffer is smaller than the error message
    let mut buf = [0u8; 4];
    assert_eq!(recv(&mut client, &mut buf, 0).unwrap_err(), Error::WouldBlock);
    assert!(client.paths().unwrap().get(0).unwrap().is_down());
}

#[test]
fn test_socket_failed_connect_keeps_the_destination() {
    let f = Fixture::new();
    let (mut client, mut server, _) = connect_to_server(&f);

    // An IPv6 destination in an IPv4 network
    let other = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 30000);
    assert_eq!(client.connect(other, f.ia()).unwrap_err(), Error::AddrFamilyMismatch);

    assert_eq!(send_connected(&mut client, b"one").unwrap(), 3);
    assert_received(&mut server, "one");
}

#[test]
fn test_socket_selector_replaces_the_selector() {
    let f = Fixture::new();
    let (mut client, mut server, _) = connect_to_server(&f);

    // The default selector chooses the path of the first packet
    assert_eq!(send_connected(&mut client, b"one").unwrap(), 3);
    assert_received(&mut server, "one");

    let first = RecordingSelector::default();
    client.set_selector(Box::new(first.clone()));
    assert_eq!(send_connected(&mut client, b"two").unwrap(), 3);
    assert_received(&mut server, "two");
    assert_eq!(first.calls(), 1);
    assert!(first.last_current().is_some());

    // The replaced selector is not called anymore
    let second = RecordingSelector::default();
    client.set_selector(Box::new(second.clone()));
    assert_eq!(send_connected(&mut client, b"three").unwrap(), 5);
    assert_received(&mut server, "three");
    assert_eq!(first.calls(), 1);
    assert_eq!(second.calls(), 1);
    assert_eq!(second.last_current(), first.last_chosen());
}

#[test]
fn test_socket_selector_survives_a_refresh() {
    let f = Fixture::new();
    let (mut client, mut server, _) = connect_to_server(&f);

    let selector = RecordingSelector::default();
    client.set_selector(Box::new(selector.clone()));
    assert_eq!(send_connected(&mut client, b"one").unwrap(), 3);
    assert_received(&mut server, "one");

    // Setting the policy of a connected socket fetches the paths again
    client.set_policy(Box::new(LeastHops)).unwrap();
    assert_eq!(send_connected(&mut client, b"two").unwrap(), 3);
    assert_received(&mut server, "two");

    // The current path is the same path in the new paths
    assert_eq!(selector.calls(), 2);
    assert_eq!(selector.last_current(), Some(0));
}

#[test]
fn test_socket_selector_recovers_from_no_path() {
    let f = Fixture::new();
    let (mut client, mut server, _) = connect_to_server(&f);

    let selector = RecordingSelector::no_path();
    client.set_selector(Box::new(selector.clone()));
    assert_eq!(send_connected(&mut client, b"one").unwrap_err(), Error::NoPaths);

    selector.0.lock().unwrap().no_path = false;
    assert_eq!(send_connected(&mut client, b"two").unwrap(), 3);
    assert_received(&mut server, "two");
    assert_eq!(selector.calls(), 2);
}

#[test]
fn test_socket_selector_not_used_unconnected() {
    let f = Fixture::new();
    let mut client = f.udp();
    let mut server = f.bound_udp();
    let server_addr = bound_address(&server);
    set_receive_timeout(&mut server, 1000);

    let selector = RecordingSelector::default();
    client.set_selector(Box::new(selector.clone()));

    assert_eq!(send_to(&mut client, b"one", server_addr, f.ia()).unwrap(), 3);
    assert_received(&mut server, "one");
    assert_eq!(selector.calls(), 0);
}

#[test]
fn test_socket_selector_not_used_with_path() {
    let f = Fixture::new();
    let (mut client, mut server, server_addr) = connect_to_server(&f);

    let selector = RecordingSelector::default();
    client.set_selector(Box::new(selector.clone()));

    // A packet with a path of its own does not need the selector
    let path = client.paths().unwrap().get(0).unwrap().clone();
    assert_eq!(client.send_msg(b"one", Dest::Addr(server_addr), f.ia(), Some(&path), 0).unwrap(), 3);
    assert_received(&mut server, "one");
    assert_eq!(selector.calls(), 0);
}

#[test]
fn test_socket_border_router_without_ifid_is_found_for_any_interface() {
    // The source address determination uses an arbitrary border router.
    let _f = Fixture::new();
    let network = Network::new(Arc::new(topology_with_border_routers(vec![BorderRouter {
        ifids: vec![7],
        addr: loopback_addr(30042),
    }])));
    let sock = Socket::new(libc::AF_INET, SOCK_DGRAM, 17, Some(network)).unwrap();
    assert_eq!(sock.local_ia().unwrap(), Ia::parse("1-ff00:0:110").unwrap());
}
