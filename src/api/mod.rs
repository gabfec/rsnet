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

//! The Rust API for applications written in Rust.
//!
//! The API mirrors the [BSD socket API](https://en.wikipedia.org/wiki/Berkeley_sockets) like the C API of csnet does,
//! but uses Rust types: [`Result`] instead of negative error codes, `std::net::SocketAddr` instead of
//! `struct sockaddr`, owned paths instead of handles that have to be freed, and closures or traits for path policies,
//! path selectors and SCMP error handlers.
//!
//! # Example
//!
//! ```no_run
//! use std::sync::Arc;
//! use scion::api::{Ia, Network, Socket, Topology};
//!
//! # fn main() -> scion::api::Result<()> {
//! let topology = Arc::new(Topology::from_file("topology/topology.json")?);
//! let network = Network::new(topology);
//!
//! let mut socket = Socket::new(&network)?;
//! socket.bind("127.0.0.100:0".parse().unwrap())?;
//! socket.connect("[fd00:f00d:cafe::7f00:55]:31000".parse().unwrap(), Ia::parse("2-ff00:0:222")?)?;
//!
//! socket.send(b"Hello, SCION!")?;
//! let mut buf = [0u8; 200];
//! let n = socket.recv(&mut buf)?;
//! println!("received {} bytes", n);
//! # Ok(())
//! # }
//! ```

use std::io::{IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Duration;

use crate::data_plane::socket::{Dest, Proto, SCION_SO_DEBUG};

pub use crate::addr::{AddrFamily, format as format_addr, parse as parse_addr};
pub use crate::common::path_collection::PathCollection;
#[cfg(not(target_os = "espidf"))]
pub use crate::control_plane::control_service::bootstrapper::bootstrap;
pub use crate::control_plane::network::Network;
pub use crate::control_plane::path_fetch::{FETCH_OPT_DEBUG, fetch as fetch_paths_with_options};
pub use crate::control_plane::path_metadata::{GeoCoordinates, IfId, LinkType, PathInterface, PathMetadata};
pub use crate::control_plane::policy::{
    self, HighestBandwidth, HighestMtu, LeastHops, LowestLatency, MinMtu, PathPolicy,
};
pub use crate::control_plane::topology::Topology;
pub use crate::data_plane::path::{Path, PathType};
pub use crate::data_plane::scmp::{
    self, ScmpEcho, ScmpError, ScmpErrorHandler, ScmpErrorInfo, ScmpTraceroute, ScmpType,
};
pub use crate::data_plane::selector::{self, DefaultSelector, PathSelector};
pub use crate::data_plane::timestamp::{Timestamp, TimestampLevel, set_hwtimestamping};
pub use crate::error::{Error, Result, strerror};
pub use crate::ia::Ia;

/// Fetches the paths from the local AS to `dst`. The paths are not ordered by a policy.
pub fn fetch_paths(network: &Network, dst: Ia) -> Result<PathCollection> {
    crate::control_plane::path_fetch::fetch(network, dst, 0)
}

/// A message that was received with [`Socket::recv_from`].
#[derive(Debug)]
pub struct Received {
    /// The number of bytes that were written into the buffer.
    pub len: usize,
    /// The address of the sender host.
    pub addr: SocketAddr,
    /// The IA of the sender.
    pub ia: Ia,
    /// The path the packet took from the sender to this host. Reverse it with [`Path::reverse`] to answer on it.
    pub path: Path,
}

/// A SCION socket.
///
/// A socket is either a UDP socket ([`Socket::new`]) or a raw SCMP socket ([`Socket::new_scmp`]). A socket can be
/// used connected (`connect`, `send`) or unconnected (`send_to`). If it has a [`Network`], paths to the destination
/// are fetched, ordered by the [policy](Socket::set_policy) and chosen by the [selector](Socket::set_selector)
/// automatically. A socket without a network ([`Socket::networkless`]) needs an explicit path for every packet.
///
/// The socket is closed when it is dropped.
#[derive(Debug)]
pub struct Socket {
    inner: crate::data_plane::socket::Socket,
}

impl Socket {
    /// Creates a UDP socket in a network.
    pub fn new(network: &Network) -> Result<Socket> {
        Self::open(network.local_addr_family(), crate::data_plane::socket::SOCK_DGRAM, Proto::Udp, Some(network.clone()))
    }

    /// Creates a raw SCMP socket in a network. Its payloads are SCMP messages, see [`ScmpEcho`] and friends.
    pub fn new_scmp(network: &Network) -> Result<Socket> {
        Self::open(network.local_addr_family(), crate::data_plane::socket::SOCK_RAW, Proto::Scmp, Some(network.clone()))
    }

    /// Creates a UDP socket without a network. It cannot be connected, must be bound before sending and needs an
    /// explicit path for every packet, see [`Socket::send_to_via`].
    pub fn networkless(family: AddrFamily) -> Result<Socket> {
        Self::open(family, crate::data_plane::socket::SOCK_DGRAM, Proto::Udp, None)
    }

    fn open(family: AddrFamily, sock_type: i32, proto: Proto, network: Option<Network>) -> Result<Socket> {
        let inner = crate::data_plane::socket::Socket::new(family.to_raw(), sock_type, proto as i32, network)?;
        Ok(Socket { inner })
    }

    /// Gives access to the underlying core socket, for the advanced operations (`recv_msg` with control messages,
    /// socket options, ...).
    pub fn as_core(&self) -> &crate::data_plane::socket::Socket {
        &self.inner
    }

    /// Gives mutable access to the underlying core socket.
    pub fn as_core_mut(&mut self) -> &mut crate::data_plane::socket::Socket {
        &mut self.inner
    }

    /// Binds the socket to an address. Port 0 selects a free port.
    pub fn bind(&mut self, addr: SocketAddr) -> Result<()> {
        self.inner.bind(addr)
    }

    /// Connects the socket to a destination: the destination of `send`, and the only sender `recv` accepts packets
    /// from. Binds the socket to the wildcard address first if it is not bound. Fetches the paths to the destination.
    pub fn connect(&mut self, addr: SocketAddr, ia: Ia) -> Result<()> {
        self.inner.connect(addr, ia)
    }

    /// Sends data to the connected destination. Returns the number of bytes sent.
    pub fn send(&mut self, data: &[u8]) -> Result<usize> {
        if self.inner.network().is_none() {
            return Err(Error::NetworkUnknown);
        }
        self.inner.send_msg(data, Dest::Connected, Ia(0), None, 0)
    }

    /// Sends the data of several buffers to the connected destination as one packet. Returns the number of bytes
    /// sent.
    pub fn send_vectored(&mut self, data: &[IoSlice<'_>]) -> Result<usize> {
        if self.inner.network().is_none() {
            return Err(Error::NetworkUnknown);
        }
        self.inner.send_msg_vectored(data, Dest::Connected, Ia(0), None, 0)
    }

    /// Sends data to a destination, on a path that is chosen automatically.
    pub fn send_to(&mut self, data: &[u8], addr: SocketAddr, ia: Ia) -> Result<usize> {
        self.inner.send_msg(data, Dest::Addr(addr), ia, None, 0)
    }

    /// Sends data to a destination on the given path. The destination of the path must be `ia`.
    pub fn send_to_via(&mut self, data: &[u8], addr: SocketAddr, ia: Ia, path: &Path) -> Result<usize> {
        self.inner.send_msg(data, Dest::Addr(addr), ia, Some(path), 0)
    }

    /// Sends the data of several buffers to a destination as one packet, on a path that is chosen automatically.
    pub fn send_to_vectored(&mut self, data: &[IoSlice<'_>], addr: SocketAddr, ia: Ia) -> Result<usize> {
        self.inner.send_msg_vectored(data, Dest::Addr(addr), ia, None, 0)
    }

    /// Like [`Socket::send_to`], with the OS send flags `MSG_CONFIRM`, `MSG_DONTWAIT` and `MSG_MORE`.
    pub fn send_to_with_flags(&mut self, data: &[u8], addr: SocketAddr, ia: Ia, flags: i32) -> Result<usize> {
        self.inner.send_msg(data, Dest::Addr(addr), ia, None, flags)
    }

    /// Receives a packet. Returns the number of bytes received, which are at most `buf.len()`; the rest of a longer
    /// packet is discarded. Receiving does not allocate memory.
    pub fn recv(&mut self, buf: &mut [u8]) -> Result<usize> {
        let mut bufs = [IoSliceMut::new(buf)];
        Ok(self.inner.recv_msg(&mut bufs, None, 0, None)?.len)
    }

    /// Receives a packet into several buffers, which are filled one after the other. Returns the number of bytes
    /// received, which are at most the total length of the buffers; the rest of a longer packet is discarded.
    pub fn recv_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> Result<usize> {
        Ok(self.inner.recv_msg(bufs, None, 0, None)?.len)
    }

    /// Receives a packet like [`Socket::recv_from`], but stores the path it took in `path`, whose buffer is reused,
    /// so that receiving does not allocate memory (see [`Path::for_receiving`]). Returns the number of bytes
    /// received, the sender address and the sender IA.
    pub fn recv_from_into(&mut self, buf: &mut [u8], path: &mut Path) -> Result<(usize, SocketAddr, Ia)> {
        let mut bufs = [IoSliceMut::new(buf)];
        let msg = self.inner.recv_msg(&mut bufs, None, 0, Some(path))?;
        Ok((msg.len, msg.src, msg.src_ia))
    }

    /// Receives a packet together with its sender and path.
    ///
    /// Packets that are not for this socket (malformed packets, packets of other protocols, packets of other hosts
    /// if the socket is connected) are skipped. SCMP errors are not returned, they mark the paths they affect as
    /// down and call the [SCMP error handler](Socket::set_scmp_error_handler). A non-blocking socket returns
    /// [`Error::WouldBlock`] if there is nothing to receive, see [`Socket::set_nonblocking`].
    pub fn recv_from(&mut self, buf: &mut [u8]) -> Result<Received> {
        self.recv_from_with_flags(buf, 0)
    }

    /// Like [`Socket::recv_from`], with the OS receive flags `MSG_DONTWAIT` and `MSG_PEEK`.
    pub fn recv_from_with_flags(&mut self, buf: &mut [u8], flags: i32) -> Result<Received> {
        let mut bufs = [IoSliceMut::new(buf)];
        let mut path = Path::empty(Ia(0));
        let msg = self.inner.recv_msg(&mut bufs, None, flags, Some(&mut path))?;
        Ok(Received { len: msg.len, addr: msg.src, ia: msg.src_ia, path })
    }

    /// Receives a packet together with the time it was received at. Call [`Socket::set_timestamp_level`] before to
    /// get timestamps of the kernel, otherwise the timestamp is taken in user space after receiving.
    pub fn recv_from_with_timestamp(&mut self, buf: &mut [u8]) -> Result<(Received, Timestamp)> {
        let mut control = [0u8; 128];
        let mut bufs = [IoSliceMut::new(buf)];
        let mut path = Path::empty(Ia(0));
        let msg = self.inner.recv_msg(&mut bufs, Some(&mut control), 0, Some(&mut path))?;
        let timestamp = self.inner.get_rx_timestamp(&control[..msg.controllen])?;
        Ok((Received { len: msg.len, addr: msg.src, ia: msg.src_ia, path }, timestamp))
    }

    /// The address the socket is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr()
    }

    /// The IA of the socket (the local AS). Fails for a networkless socket.
    pub fn local_ia(&self) -> Result<Ia> {
        self.inner.local_ia()
    }

    /// The file descriptor of the underlying system socket, for example to poll it.
    pub fn as_raw_fd(&self) -> RawFd {
        self.inner.as_raw_fd()
    }

    /// Makes the socket (non-)blocking.
    pub fn set_nonblocking(&mut self, nonblocking: bool) -> Result<()> {
        // SAFETY: plain syscalls on the descriptor of the socket.
        unsafe {
            let flags = libc::fcntl(self.inner.fd, libc::F_GETFL);
            if flags < 0 {
                return Err(Error::Generic);
            }
            let flags = if nonblocking { flags | libc::O_NONBLOCK } else { flags & !libc::O_NONBLOCK };
            if libc::fcntl(self.inner.fd, libc::F_SETFL, flags) < 0 {
                return Err(Error::Generic);
            }
        }
        Ok(())
    }

    /// Sets the time `recv` blocks for. `None` blocks forever.
    pub fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<()> {
        let tv = match timeout {
            None => libc::timeval { tv_sec: 0, tv_usec: 0 },
            Some(d) => libc::timeval {
                tv_sec: d.as_secs() as _,
                tv_usec: d.subsec_micros() as _,
            },
        };
        // SAFETY: timeval is plain old data.
        let bytes = unsafe {
            std::slice::from_raw_parts(&tv as *const libc::timeval as *const u8, std::mem::size_of::<libc::timeval>())
        };
        self.inner.set_opt(libc::SOL_SOCKET, libc::SO_RCVTIMEO, bytes)
    }

    /// Enables or disables debug output of the library for this socket.
    pub fn set_debug(&mut self, debug: bool) {
        self.inner.set_debug(debug);
    }

    /// Sets the path selection policy. The policy orders (and may filter) the paths to a destination; the first path
    /// is the preferred one. A new socket uses [`LeastHops`]. The paths of a connected socket are fetched again.
    pub fn set_policy(&mut self, policy: impl PathPolicy + 'static) -> Result<()> {
        self.inner.set_policy(Box::new(policy))
    }

    /// Sets the path selector, which a connected socket uses to choose the path of each packet from the paths the
    /// policy left. A new socket uses [`DefaultSelector`].
    pub fn set_selector(&mut self, selector: impl PathSelector + 'static) {
        self.inner.set_selector(Box::new(selector));
    }

    /// Sets the handler that is called when the socket receives an SCMP error.
    pub fn set_scmp_error_handler(&mut self, handler: impl FnMut(&ScmpError<'_>) + Send + 'static) {
        self.inner.set_scmp_error_handler(Some(Box::new(handler)));
    }

    /// The paths of a connected socket, in the order of the policy.
    pub fn paths(&self) -> Option<&PathCollection> {
        self.inner.paths()
    }

    /// Sets the level of timestamps the kernel provides for the packets of the socket.
    pub fn set_timestamp_level(&mut self, level: TimestampLevel) -> Result<()> {
        self.inner.set_timestamp_level(level)
    }

    /// The timestamp of the packet that was sent last. `timeout` is how long to wait for the kernel timestamp.
    pub fn tx_timestamp(&mut self, timeout: Duration) -> Result<Timestamp> {
        self.inner.get_tx_timestamp(timeout.as_millis().min(i32::MAX as u128) as i32)
    }

    /// Sets a socket option of the underlying system socket.
    pub fn set_opt(&mut self, level: i32, name: i32, value: &[u8]) -> Result<()> {
        if level == libc::SOL_SOCKET && name == SCION_SO_DEBUG {
            self.inner.set_debug(value.first().is_some_and(|b| *b != 0));
            return Ok(());
        }
        self.inner.set_opt(level, name, value)
    }

    /// Gets a socket option of the underlying system socket into `value`. Returns the length of the option value.
    /// The debug option `SCION_SO_DEBUG` is answered by the library, see [`Socket::set_debug`].
    pub fn get_opt(&self, level: i32, name: i32, value: &mut [u8]) -> Result<usize> {
        if level == libc::SOL_SOCKET && name == SCION_SO_DEBUG {
            let debug = (self.inner.debug() as i32).to_ne_bytes();
            let len = value.len().min(debug.len());
            value[..len].copy_from_slice(&debug[..len]);
            return Ok(len);
        }
        self.inner.get_opt(level, name, value)
    }

    /// Allows or forbids sending to broadcast addresses (`SO_BROADCAST`).
    pub fn set_broadcast(&mut self, broadcast: bool) -> Result<()> {
        self.set_opt(libc::SOL_SOCKET, libc::SO_BROADCAST, &(broadcast as libc::c_int).to_ne_bytes())
    }

    /// Whether sending to broadcast addresses is allowed, see [`Socket::set_broadcast`].
    pub fn broadcast(&self) -> Result<bool> {
        Ok(self.get_int_opt(libc::SOL_SOCKET, libc::SO_BROADCAST)? != 0)
    }

    /// Takes the pending error of the underlying system socket (`SO_ERROR`), which clears it. `None` if there is no
    /// pending error.
    pub fn take_error(&self) -> Result<Option<std::io::Error>> {
        let errno = self.get_int_opt(libc::SOL_SOCKET, libc::SO_ERROR)?;
        Ok((errno != 0).then(|| std::io::Error::from_raw_os_error(errno)))
    }

    fn get_int_opt(&self, level: i32, name: i32) -> Result<libc::c_int> {
        let mut value = [0u8; std::mem::size_of::<libc::c_int>()];
        self.inner.get_opt(level, name, &mut value)?;
        Ok(libc::c_int::from_ne_bytes(value))
    }
}

impl From<Topology> for Network {
    fn from(topology: Topology) -> Network {
        Network::new(Arc::new(topology))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{IoSlice, IoSliceMut};
    use std::time::Duration;

    use super::*;
    use crate::data_plane::socket::test_fixture::{Fixture, loopback_addr};

    fn bound_socket(f: &Fixture) -> Socket {
        let mut socket = Socket::new(&f.network).unwrap();
        socket.bind(loopback_addr(0)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        socket
    }

    #[test]
    fn vectored_round_trip_on_a_connected_socket() {
        let f = Fixture::new();
        let mut client = bound_socket(&f);
        let mut server = bound_socket(&f);

        let data = [IoSlice::new(b"Hello, "), IoSlice::new(b"SCION!")];
        assert_eq!(client.send_vectored(&data).unwrap_err(), Error::NotConnected);
        client.connect(server.local_addr().unwrap(), f.ia()).unwrap();
        assert_eq!(client.send_vectored(&data).unwrap(), 13);

        let (mut first, mut second, mut third) = ([0u8; 4], [0u8; 5], [0u8; 10]);
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second), IoSliceMut::new(&mut third)];
        assert_eq!(server.recv_vectored(&mut bufs).unwrap(), 13);
        assert_eq!(&first, b"Hell");
        assert_eq!(&second, b"o, SC");
        assert_eq!(&third[..4], b"ION!");
    }

    #[test]
    fn send_vectored_needs_a_network() {
        let mut socket = Socket::networkless(AddrFamily::Inet).unwrap();
        assert_eq!(socket.send_vectored(&[IoSlice::new(b"data")]).unwrap_err(), Error::NetworkUnknown);
    }

    #[test]
    fn socket_options() {
        let f = Fixture::new();
        let mut socket = Socket::new(&f.network).unwrap();

        assert!(!socket.broadcast().unwrap());
        socket.set_broadcast(true).unwrap();
        assert!(socket.broadcast().unwrap());
        socket.set_broadcast(false).unwrap();
        assert!(!socket.broadcast().unwrap());

        assert!(socket.take_error().unwrap().is_none());

        // The debug option is answered by the library
        let mut value = [0u8; 4];
        assert_eq!(socket.get_opt(libc::SOL_SOCKET, SCION_SO_DEBUG, &mut value).unwrap(), 4);
        assert_eq!(i32::from_ne_bytes(value), 0);
        socket.set_debug(true);
        socket.get_opt(libc::SOL_SOCKET, SCION_SO_DEBUG, &mut value).unwrap();
        assert_eq!(i32::from_ne_bytes(value), 1);

        // The other options are the ones of the system socket
        socket.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
        let mut timeout = [0u8; std::mem::size_of::<libc::timeval>()];
        assert_eq!(socket.get_opt(libc::SOL_SOCKET, libc::SO_RCVTIMEO, &mut timeout).unwrap(), timeout.len());
        assert_eq!(socket.get_opt(libc::SOL_SOCKET, 9999, &mut value).unwrap_err(), Error::SockOptInvalid);
    }
}
