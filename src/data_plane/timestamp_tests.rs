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

use std::time::Duration;

use super::*;
use crate::data_plane::socket::test_fixture::*;
use crate::data_plane::timestamp::SCM_TIMESTAMPING_LEN;

use std::io::IoSliceMut;

fn now() -> Duration {
    let t = now_realtime().unwrap();
    to_duration(&t)
}

// Checks that a timestamp was taken between two readings of the clock.
fn assert_taken_between(time: Duration, before: Duration, after: Duration) {
    assert!(time >= before, "{:?} is before {:?}", time, before);
    assert!(after >= time, "{:?} is after {:?}", time, after);
}

fn send_packet(f: &Fixture, sender: &mut Socket, receiver: &Socket) {
    let addr = bound_address(receiver);
    assert_eq!(send_to(sender, b"x", addr, f.ia()).unwrap(), 1);
}

// Sends a packet from one socket to another and receives it with the control messages. Returns the length of the
// control messages.
fn send_and_receive(f: &Fixture, sender: &mut Socket, receiver: &mut Socket, control: &mut [u8]) -> usize {
    send_packet(f, sender, receiver);
    let mut buf = [0u8; 16];
    let mut bufs = [IoSliceMut::new(&mut buf)];
    let ctrl = if control.is_empty() { None } else { Some(control) };
    let msg = receiver.recv_msg(&mut bufs, ctrl, 0, None).unwrap();
    assert_eq!(msg.len, 1);
    msg.controllen
}

fn set_timestamping(sock: &mut Socket, flags: u32) {
    sock.set_opt(libc::SOL_SOCKET, SO_TIMESTAMPING, &(flags as i32).to_ne_bytes()).unwrap();
}

fn get_timestamping(sock: &Socket) -> i32 {
    let mut buf = [0u8; 4];
    assert_eq!(sock.get_opt(libc::SOL_SOCKET, SO_TIMESTAMPING, &mut buf).unwrap(), 4);
    i32::from_ne_bytes(buf)
}

// The flags to timestamp the sent packets with the clock of the system, and to number them.
const TRANSMIT_TIMESTAMPING: u32 =
    libc::SOF_TIMESTAMPING_SOFTWARE | libc::SOF_TIMESTAMPING_TX_SOFTWARE | libc::SOF_TIMESTAMPING_OPT_ID;

#[test]
fn test_receive_timestamp_without_the_kernel() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    set_receive_timeout(&mut receiver, 1000);

    let before = now();
    let controllen = send_and_receive(&f, &mut sender, &mut receiver, &mut []);
    assert_eq!(controllen, 0);

    // The kernel did not provide a timestamp, so the time is taken in user space.
    let timestamp = receiver.get_rx_timestamp(&[]).unwrap();
    let after = now();
    assert_eq!(timestamp.level, TimestampLevel::User);
    assert_taken_between(timestamp.time, before, after);
}

#[test]
fn test_transmit_timestamp_without_the_kernel() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let receiver = f.bound_udp();

    let before = now();
    send_packet(&f, &mut sender, &receiver);

    // The time is the one just before sending.
    let timestamp = sender.get_tx_timestamp(1000).unwrap();
    let after = now();
    assert_eq!(timestamp.level, TimestampLevel::User);
    assert_taken_between(timestamp.time, before, after);
}

#[test]
fn test_receive_timestamp_of_the_kernel() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    set_receive_timeout(&mut receiver, 1000);

    set_timestamping(&mut receiver, libc::SOF_TIMESTAMPING_SOFTWARE | libc::SOF_TIMESTAMPING_RX_SOFTWARE);
    wait_for_kernel_timestamping();

    let mut control = ControlBuffer::new();
    let before = now();
    let controllen = send_and_receive(&f, &mut sender, &mut receiver, &mut control.0[..cmsg_space(SCM_TIMESTAMPING_LEN)]);

    let timestamp = receiver.get_rx_timestamp(&control.0[..controllen]).unwrap();
    let after = now();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
    assert_taken_between(timestamp.time, before, after);
}

#[test]
fn test_receive_timestamp_of_the_hardware_flags() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    set_receive_timeout(&mut receiver, 1000);

    // The kernel accepts the flags without a network card that supports them, and still gives the system clock.
    set_timestamping(
        &mut receiver,
        libc::SOF_TIMESTAMPING_SOFTWARE
            | libc::SOF_TIMESTAMPING_RX_SOFTWARE
            | libc::SOF_TIMESTAMPING_RAW_HARDWARE
            | libc::SOF_TIMESTAMPING_RX_HARDWARE,
    );
    wait_for_kernel_timestamping();

    let mut control = ControlBuffer::new();
    let controllen = send_and_receive(&f, &mut sender, &mut receiver, &mut control.0[..cmsg_space(SCM_TIMESTAMPING_LEN)]);

    let timestamp = receiver.get_rx_timestamp(&control.0[..controllen]).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
}

#[test]
fn test_transmit_timestamp_of_the_kernel() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let receiver = f.bound_udp();
    set_timestamping(&mut sender, TRANSMIT_TIMESTAMPING);

    assert_eq!(sender.get_tx_timestamp(0).unwrap_err(), Error::NoTimestamp);

    let before = now();
    send_packet(&f, &mut sender, &receiver);

    let timestamp = sender.get_tx_timestamp(1000).unwrap();
    let after = now();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
    assert_taken_between(timestamp.time, before, after);

    // The timestamp can be asked for again.
    let again = sender.get_tx_timestamp(0).unwrap();
    assert_eq!(again, timestamp);
}

#[test]
fn test_transmit_timestamp_is_of_the_last_packet() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let receiver = f.bound_udp();
    set_timestamping(&mut sender, TRANSMIT_TIMESTAMPING);

    // The timestamps of the first two packets are never read.
    send_packet(&f, &mut sender, &receiver);
    send_packet(&f, &mut sender, &receiver);

    let before = now();
    send_packet(&f, &mut sender, &receiver);

    let timestamp = sender.get_tx_timestamp(1000).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
    assert!(timestamp.time >= before);
}

#[test]
fn test_transmit_timestamp_option_change() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let receiver = f.bound_udp();
    set_timestamping(&mut sender, TRANSMIT_TIMESTAMPING);

    send_packet(&f, &mut sender, &receiver);
    send_packet(&f, &mut sender, &receiver);

    // The kernel keeps numbering the packets, as the numbering stays switched on.
    set_timestamping(&mut sender, TRANSMIT_TIMESTAMPING | libc::SOF_TIMESTAMPING_RX_SOFTWARE);

    let before = now();
    send_packet(&f, &mut sender, &receiver);

    let timestamp = sender.get_tx_timestamp(1000).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
    assert!(timestamp.time >= before);
}

#[test]
fn test_transmit_timestamp_numbering_reset() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let receiver = f.bound_udp();

    set_timestamping(&mut sender, TRANSMIT_TIMESTAMPING);
    send_packet(&f, &mut sender, &receiver);
    std::thread::sleep(Duration::from_millis(50));

    // The kernel numbers the packets from zero again, the timestamp of the old packet must not be taken for the new.
    set_timestamping(&mut sender, 0);
    set_timestamping(&mut sender, TRANSMIT_TIMESTAMPING);
    let before = now();
    send_packet(&f, &mut sender, &receiver);

    let timestamp = sender.get_tx_timestamp(1000).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
    assert!(timestamp.time >= before);
}

#[test]
fn test_transmit_timestamp_needs_the_numbering() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let receiver = f.bound_udp();
    set_timestamping(&mut sender, libc::SOF_TIMESTAMPING_SOFTWARE | libc::SOF_TIMESTAMPING_TX_SOFTWARE);
    send_packet(&f, &mut sender, &receiver);

    assert_eq!(sender.get_tx_timestamp(100).unwrap_err(), Error::SockOptInvalid);
}

#[test]
fn test_timestamping_option_can_be_read_back() {
    let f = Fixture::new();
    let mut sock = f.udp();

    set_timestamping(&mut sock, TRANSMIT_TIMESTAMPING);
    assert_eq!(get_timestamping(&sock) as u32, TRANSMIT_TIMESTAMPING);
}

#[test]
fn test_timestamp_level_sets_the_option() {
    let f = Fixture::new();
    let mut sock = f.udp();

    // Each level replaces the previous one.
    let kernel_flags = TRANSMIT_TIMESTAMPING | libc::SOF_TIMESTAMPING_RX_SOFTWARE | libc::SOF_TIMESTAMPING_OPT_TSONLY;
    let hardware_flags = kernel_flags
        | libc::SOF_TIMESTAMPING_RAW_HARDWARE
        | libc::SOF_TIMESTAMPING_RX_HARDWARE
        | libc::SOF_TIMESTAMPING_TX_HARDWARE;
    let cases = [
        (TimestampLevel::Hardware, hardware_flags),
        (TimestampLevel::Kernel, kernel_flags),
        (TimestampLevel::User, 0),
    ];

    for (level, flags) in cases {
        sock.set_timestamp_level(level).unwrap();
        assert_eq!(get_timestamping(&sock) as u32, flags);
    }
}

#[test]
fn test_timestamp_level_kernel() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    set_receive_timeout(&mut receiver, 1000);
    sender.set_timestamp_level(TimestampLevel::Kernel).unwrap();
    receiver.set_timestamp_level(TimestampLevel::Kernel).unwrap();
    wait_for_kernel_timestamping();

    let mut control = ControlBuffer::new();
    let controllen = send_and_receive(&f, &mut sender, &mut receiver, &mut control.0[..cmsg_space(SCM_TIMESTAMPING_LEN)]);

    let timestamp = receiver.get_rx_timestamp(&control.0[..controllen]).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
    let timestamp = sender.get_tx_timestamp(1000).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::Kernel);
}

// Makes a control buffer with a message that holds the given timestamps of the kernel.
fn make_timestamp_control(kernel_time: libc::timespec, hardware_time: libc::timespec) -> (ControlBuffer, usize) {
    let timestamps = [kernel_time, libc::timespec { tv_sec: 0, tv_nsec: 0 }, hardware_time];
    let mut control = ControlBuffer::new();
    let hdr = libc::cmsghdr {
        cmsg_len: (cmsg_space(0) + SCM_TIMESTAMPING_LEN) as _,
        cmsg_level: libc::SOL_SOCKET,
        cmsg_type: SCM_TIMESTAMPING,
    };
    // SAFETY: the buffer is large enough for the header and the timestamps, which are plain old data.
    unsafe {
        std::ptr::write_unaligned(control.0.as_mut_ptr() as *mut libc::cmsghdr, hdr);
        std::ptr::copy_nonoverlapping(
            timestamps.as_ptr() as *const u8,
            control.0.as_mut_ptr().add(cmsg_space(0)),
            SCM_TIMESTAMPING_LEN,
        );
    }
    let len = cmsg_space(SCM_TIMESTAMPING_LEN);
    (control, len)
}

#[test]
fn test_receive_timestamp_level_limit() {
    let f = Fixture::new();
    let mut sock = f.udp();

    let kernel_time = libc::timespec { tv_sec: 100, tv_nsec: 1 };
    let hardware_time = libc::timespec { tv_sec: 200, tv_nsec: 2 };
    let none = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let cases = [
        (TimestampLevel::Hardware, kernel_time, hardware_time, TimestampLevel::Hardware),
        (TimestampLevel::Kernel, kernel_time, hardware_time, TimestampLevel::Kernel),
        (TimestampLevel::User, kernel_time, hardware_time, TimestampLevel::User),
        // The best timestamp is missing.
        (TimestampLevel::Hardware, kernel_time, none, TimestampLevel::Kernel),
        // The only timestamp is above the level.
        (TimestampLevel::Kernel, none, hardware_time, TimestampLevel::User),
    ];

    for (level, kernel, hardware, expected) in cases {
        sock.set_timestamp_level(level).unwrap();

        let (control, len) = make_timestamp_control(kernel, hardware);
        let timestamp = sock.get_rx_timestamp(&control.0[..len]).unwrap();
        assert_eq!(timestamp.level, expected);
        match expected {
            TimestampLevel::Hardware => assert_eq!(timestamp.time, to_duration(&hardware_time)),
            TimestampLevel::Kernel => assert_eq!(timestamp.time, to_duration(&kernel_time)),
            TimestampLevel::User => {}
        }
    }
}

#[test]
fn test_timestamp_level_user() {
    let f = Fixture::new();
    let mut sender = f.bound_udp();
    let mut receiver = f.bound_udp();
    set_receive_timeout(&mut receiver, 1000);

    // The kernel does not provide timestamps after they were switched off.
    sender.set_timestamp_level(TimestampLevel::Kernel).unwrap();
    receiver.set_timestamp_level(TimestampLevel::Kernel).unwrap();
    sender.set_timestamp_level(TimestampLevel::User).unwrap();
    receiver.set_timestamp_level(TimestampLevel::User).unwrap();
    wait_for_kernel_timestamping();

    let mut control = ControlBuffer::new();
    let controllen = send_and_receive(&f, &mut sender, &mut receiver, &mut control.0[..cmsg_space(SCM_TIMESTAMPING_LEN)]);

    let timestamp = receiver.get_rx_timestamp(&control.0[..controllen]).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::User);
    let timestamp = sender.get_tx_timestamp(1000).unwrap();
    assert_eq!(timestamp.level, TimestampLevel::User);
}

#[test]
fn test_hardware_timestamping_of_an_invalid_interface() {
    // A name the kernel cannot have
    assert_eq!(set_hwtimestamping("", true).unwrap_err(), Error::AddrNotAvailable);
    assert_eq!(
        set_hwtimestamping("an-interface-name-that-is-too-long", true).unwrap_err(),
        Error::AddrNotAvailable
    );

    // Without the privilege to administer the network the kernel refuses before it looks for the interface.
    let e = set_hwtimestamping("no-such-if0", true).unwrap_err();
    assert!(e == Error::AddrNotAvailable || e == Error::PermissionDenied);
}

#[test]
fn test_hardware_timestamping_of_the_loopback_interface() {
    // The loopback interface has no hardware to take timestamps.
    let e = set_hwtimestamping("lo", true).unwrap_err();
    assert!(e == Error::NotSupported || e == Error::PermissionDenied);
}
