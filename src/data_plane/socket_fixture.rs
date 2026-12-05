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

//! The fixture of the socket tests. The tests only use loopback sockets in the local AS. A path within the local AS
//! is empty, so it is created without a control service and packets go straight to the destination address.

use std::io::IoSliceMut;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use crate::addr::AddrFamily;
use crate::control_plane::network::Network;
use crate::control_plane::topology::{BorderRouter, Topology};
use crate::data_plane::socket::{Dest, RecvMsg, SOCK_DGRAM, Socket};
use crate::error::Result;
use crate::ia::Ia;

// The tests count file descriptors and change process-wide state (the kernel enables timestamps in the background),
// so they run one after another.
static SERIAL: Mutex<()> = Mutex::new(());

pub(crate) struct Fixture {
    pub network: Network,
    _guard: MutexGuard<'static, ()>,
}

pub(crate) fn topology_with_border_routers(border_routers: Vec<BorderRouter>) -> Topology {
    Topology {
        ia: Ia::parse("1-ff00:0:110").unwrap(),
        local_core: false,
        local_addr_family: AddrFamily::Inet,
        border_routers,
        control_plane: crate::control_plane::control_service::ControlService::new("127.0.0.1:30252".parse().unwrap()),
    }
}

impl Fixture {
    pub fn new() -> Fixture {
        let guard = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        // The socket determines its source address by connecting to a border router.
        let topology = topology_with_border_routers(vec![BorderRouter {
            ifids: vec![1],
            addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 30042),
        }]);
        Fixture { network: Network::new(Arc::new(topology)), _guard: guard }
    }

    pub fn ia(&self) -> Ia {
        self.network.topology.local_ia()
    }

    pub fn open(&self, sock_type: i32, protocol: i32) -> Socket {
        Socket::new(libc::AF_INET, sock_type, protocol, Some(self.network.clone())).unwrap()
    }

    pub fn udp(&self) -> Socket {
        self.open(SOCK_DGRAM, 17)
    }

    pub fn scmp(&self) -> Socket {
        self.open(libc::SOCK_RAW, 202)
    }

    /// A UDP socket bound to an ephemeral loopback port.
    pub fn bound_udp(&self) -> Socket {
        let mut sock = self.udp();
        bind_loopback(&mut sock);
        sock
    }
}

pub(crate) fn loopback_addr(port: u16) -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)
}

/// Binds the socket to an ephemeral loopback port.
pub(crate) fn bind_loopback(sock: &mut Socket) {
    sock.bind(loopback_addr(0)).unwrap();
}

/// Returns the address a bound socket is bound to.
pub(crate) fn bound_address(sock: &Socket) -> SocketAddr {
    sock.local_addr().unwrap()
}

pub(crate) fn set_receive_timeout(sock: &mut Socket, milliseconds: u64) {
    let d = Duration::from_millis(milliseconds);
    let tv = libc::timeval { tv_sec: d.as_secs() as _, tv_usec: d.subsec_micros() as _ };
    // SAFETY: timeval is plain old data.
    let bytes = unsafe {
        std::slice::from_raw_parts(&tv as *const libc::timeval as *const u8, std::mem::size_of::<libc::timeval>())
    };
    sock.set_opt(libc::SOL_SOCKET, libc::SO_RCVTIMEO, bytes).unwrap();
}

pub(crate) fn send_to(sock: &mut Socket, data: &[u8], addr: SocketAddr, ia: Ia) -> Result<usize> {
    sock.send_msg(data, Dest::Addr(addr), ia, None, 0)
}

pub(crate) fn recv(sock: &mut Socket, buf: &mut [u8], flags: i32) -> Result<RecvMsg> {
    let mut bufs = [IoSliceMut::new(buf)];
    sock.recv_msg(&mut bufs, None, flags, None)
}

/// A buffer with the alignment of a control message header.
#[repr(align(8))]
pub(crate) struct ControlBuffer(pub [u8; 256]);

impl ControlBuffer {
    pub fn new() -> ControlBuffer {
        ControlBuffer([0; 256])
    }
}

/// The kernel enables the software receive timestamps in the background when the first socket asks for them. A packet
/// that arrives right after the socket option is set may not get a timestamp, so wait a bit.
pub(crate) fn wait_for_kernel_timestamping() {
    std::thread::sleep(Duration::from_millis(50));
}
