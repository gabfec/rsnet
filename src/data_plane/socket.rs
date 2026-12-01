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

//! The SCION socket: a BSD-socket-like API to send and receive SCION packets.

use std::io::{IoSlice, IoSliceMut};
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::RawFd;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::addr::AddrFamily;
use crate::common::path_collection::PathCollection;
use crate::control_plane::network::Network;
use crate::control_plane::path_fetch;
use crate::control_plane::policy::{LeastHops, PathPolicy};
use crate::control_plane::topology::INTERFACE_ANY;
use crate::data_plane::checksum::Checksum;
use crate::data_plane::packet::{ADDR_TYPE_T4IP, ADDR_TYPE_T16IP, MAX_CMN_ADDR_HDR_LEN, MAX_HDR_LEN, Packet};
use crate::data_plane::path::{Path, PathType};
use crate::data_plane::path_cache::PathCache;
use crate::data_plane::scmp::{self, SCMP_HDR_LEN, ScmpError, ScmpErrorHandler};
use crate::data_plane::selector::{DefaultSelector, PathSelector};
use crate::data_plane::timestamp::{
    SCM_TIMESTAMPING, SO_TIMESTAMPING, TimestampState, cmsg_space, cmsgs,
};
use crate::data_plane::udp::{UDP_HDR_LEN, Udp};
use crate::data_plane::underlay;
use crate::error::{Error, Result};
use crate::ia::Ia;
use crate::util::{sockaddr, sys};

/// The socket option (at level `SOL_SOCKET`) that enables debug output of the library.
pub const SCION_SO_DEBUG: i32 = 200;

/// The option of the path fetching that prints debug output.
pub const FETCH_OPT_DEBUG: u32 = path_fetch::FETCH_OPT_DEBUG;

const IMPLEMENTED_SEND_FLAGS: i32 = sys::MSG_CONFIRM | libc::MSG_DONTWAIT | libc::MSG_MORE;
const IMPLEMENTED_RECV_FLAGS: i32 = libc::MSG_DONTWAIT | libc::MSG_PEEK | sys::MSG_ERRQUEUE;
const PATH_EXPIRATION_THRESHOLD_IN_SECONDS: i64 = 60;
const SOCK_TYPE_MASK: i32 = 0xF;

/// The maximum number of buffers in a message that is sent or received (`SCION_IOV_MAX`).
pub const IOV_MAX: usize = 64;

// The maximum length of a SCION packet with an SCMP message, so an SCMP error is received whole in a buffer of it.
// https://github.com/scionproto/scion/blob/1774186e80e43118a2f9a3f7e989d4af3479a937/pkg/slayers/scmp.go#L39
const RECV_HEAD_LEN: usize = 1232;
const _: () = assert!(RECV_HEAD_LEN >= MAX_HDR_LEN + UDP_HDR_LEN, "the headers must fit in the head buffer");

/// The socket types that are supported. May be combined with the OS flags `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
pub const SOCK_DGRAM: i32 = libc::SOCK_DGRAM;
pub const SOCK_RAW: i32 = sys::SOCK_RAW;

/// The protocols that SCION supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Proto {
    /// User Datagram Protocol
    Udp = 17,
    /// SCION Control Message Protocol
    Scmp = 202,
}

impl Proto {
    pub fn from_raw(raw: i32) -> Option<Proto> {
        match raw {
            17 => Some(Proto::Udp),
            202 => Some(Proto::Scmp),
            _ => None,
        }
    }
}

/// Where a message is sent to.
#[derive(Clone, Copy, Debug)]
pub enum Dest {
    /// The destination the socket is connected to.
    Connected,
    /// An explicit destination host (in the destination IA that is passed separately).
    Addr(SocketAddr),
    /// A destination address of an unsupported kind (for the C API: an unknown family or a wrong length).
    Invalid,
}

/// A received message.
#[derive(Debug)]
pub struct RecvMsg {
    /// The number of bytes received (written into the buffers).
    pub len: usize,
    /// The address of the sender host (the port is 0 for SCMP).
    pub src: SocketAddr,
    /// The IA of the sender.
    pub src_ia: Ia,
    /// The `msg_flags` of the message: those the kernel returned, with `MSG_TRUNC` set if the data did not fit into
    /// the buffers.
    pub msg_flags: i32,
    /// The number of bytes of the control buffer that are used.
    pub controllen: usize,
}

/// A SCION socket.
pub struct Socket {
    pub(crate) fd: RawFd,
    local_addr_family: AddrFamily,
    sock_type: i32,
    protocol: Proto,
    network: Option<Network>,
    src_port: u16,
    src_ip: Option<IpAddr>,
    dst_addr: Option<SocketAddr>,
    dst_ia: Ia,
    paths: Option<PathCollection>,
    policy: Box<dyn PathPolicy>,
    selector: Box<dyn PathSelector>,
    current_path: Option<usize>,
    /// The paths to the destinations that the socket is not connected to.
    path_cache: PathCache,
    scmp_error_handler: Option<ScmpErrorHandler>,
    is_bound: bool,
    is_connected: bool,
    debug: bool,
    pub(crate) timestamps: TimestampState,
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn strerror(code: i32) -> String {
    std::io::Error::from_raw_os_error(code).to_string()
}

fn sockaddr_eq(protocol: Proto, a: &SocketAddr, b: &SocketAddr) -> bool {
    let ignore_port = protocol == Proto::Scmp;
    a.is_ipv4() == b.is_ipv4() && a.ip() == b.ip() && (ignore_port || a.port() == b.port())
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// The address type and the raw address of an IP address, in a buffer of 16 bytes.
fn raw_addr(ip: &IpAddr) -> (u8, [u8; 16], usize) {
    let mut raw = [0u8; 16];
    match ip {
        IpAddr::V4(a) => {
            raw[..4].copy_from_slice(&a.octets());
            (ADDR_TYPE_T4IP, raw, 4)
        }
        IpAddr::V6(a) => {
            raw.copy_from_slice(&a.octets());
            (ADDR_TYPE_T16IP, raw, 16)
        }
    }
}

/// Finds the buffer that contains the byte at the offset, and makes the offset relative to that buffer.
fn find_iov(bufs: &[IoSliceMut<'_>], offset: &mut usize) -> usize {
    let mut i = 0;
    while *offset >= bufs[i].len() {
        *offset -= bufs[i].len();
        i += 1;
    }
    i
}

/// Moves bytes in the buffers to a later offset. They are moved from the end, so they are not overwritten before
/// they are moved.
fn iov_move_forward(bufs: &mut [IoSliceMut<'_>], dst: usize, src: usize, mut len: usize) {
    while len > 0 {
        let mut src_offset = src + len - 1;
        let src_i = find_iov(bufs, &mut src_offset);
        let mut dst_offset = dst + len - 1;
        let dst_i = find_iov(bufs, &mut dst_offset);

        // The last bytes that are in one buffer both where they are and where they go
        let chunk = (src_offset.min(dst_offset) + 1).min(len);
        let src_start = src_offset + 1 - chunk;
        let dst_start = dst_offset + 1 - chunk;
        if src_i == dst_i {
            bufs[dst_i].copy_within(src_start..src_start + chunk, dst_start);
        } else {
            let src_ptr = bufs[src_i][src_start..].as_ptr();
            // SAFETY: the two buffers are different, so they do not overlap, and both hold chunk bytes from the start.
            unsafe { std::ptr::copy_nonoverlapping(src_ptr, bufs[dst_i][dst_start..].as_mut_ptr(), chunk) };
        }
        len -= chunk;
    }
}

/// Copies bytes to the start of the buffers.
fn copy_to_iov(bufs: &mut [IoSliceMut<'_>], mut src: &[u8]) {
    for buf in bufs.iter_mut() {
        if src.is_empty() {
            break;
        }
        let chunk = buf.len().min(src.len());
        buf[..chunk].copy_from_slice(&src[..chunk]);
        src = &src[chunk..];
    }
}

/// Puts the data of a received packet at the start of the buffers, as much as fits. The kernel received the first
/// part of the data in the head buffer and the rest at the start of the buffers. Returns the length that fits.
fn move_data_to_iov(bufs: &mut [IoSliceMut<'_>], buf_len: usize, head_data: &[u8], rest_len: usize) -> usize {
    let first_len = head_data.len().min(buf_len);
    let moved_len = rest_len.min(buf_len - first_len);
    if first_len > 0 {
        iov_move_forward(bufs, first_len, 0, moved_len);
        copy_to_iov(bufs, &head_data[..first_len]);
    }
    first_len + moved_len
}

/// Removes the control messages that the library does not implement, and moves the others to the start of the
/// buffer. Returns the new length of the control messages.
fn remove_unimplemented_control_messages(control: &mut [u8], controllen: usize) -> usize {
    let controllen = controllen.min(control.len());
    let kept_messages: Vec<(usize, usize)> = cmsgs(&control[..controllen])
        .filter(|(_, _, c)| c.level == libc::SOL_SOCKET && c.ty == SCM_TIMESTAMPING)
        .map(|(offset, _, c)| (offset, cmsg_space(c.data.len()).min(controllen - offset)))
        .collect();

    let mut kept = 0;
    for (offset, space) in kept_messages {
        control.copy_within(offset..offset + space, kept);
        kept += space;
    }
    kept
}

impl Socket {
    /// Creates a SCION socket.
    ///
    /// `addr_family` is `AF_INET` or `AF_INET6`. `sock_type` is `SOCK_DGRAM` (the protocol must be UDP) or
    /// `SOCK_RAW`, which can be ORed with OS flags like `SOCK_NONBLOCK`. `protocol` is 17 (UDP) or 202 (SCMP). If the
    /// `network` is `None`, the socket is in networkless mode. Networkless sockets cannot be connected, must always be
    /// bound manually before sending and always need an explicit path when sending.
    pub fn new(addr_family: i32, sock_type: i32, protocol: i32, network: Option<Network>) -> Result<Socket> {
        if let Some(network) = &network {
            if network.local_addr_family().to_raw() != addr_family {
                return Err(Error::NetworkAddrFamilyMismatch);
            }
        }
        let local_addr_family = AddrFamily::from_raw(addr_family)?;

        // Get rid of the flags
        let socket_type = sock_type & SOCK_TYPE_MASK;
        if socket_type == SOCK_DGRAM {
            // DGRAM sockets must have protocol UDP
            if protocol != Proto::Udp as i32 {
                return Err(Error::ProtoIncompatible);
            }
        } else if socket_type != SOCK_RAW {
            // RAW: any protocol is allowed
            return Err(Error::SockTypeUnknown);
        }

        // Add original flags to datagram socket
        let underlying_socket_type = SOCK_DGRAM | (sock_type & !SOCK_TYPE_MASK);

        let protocol = Proto::from_raw(protocol).ok_or(Error::ProtoUnknown)?;

        // SAFETY: plain syscall.
        let fd = unsafe { libc::socket(addr_family, underlying_socket_type, 0) };
        if fd == -1 {
            let e = errno();
            eprintln!("ERROR: encountered an unexpected error when creating the socket ({}, code {})", strerror(e), e);
            return Err(Error::Generic);
        }

        // From here on, the descriptor is closed by Drop if creating the socket fails.
        let mut socket = Socket {
            fd,
            local_addr_family,
            sock_type,
            protocol,
            network,
            src_port: 0,
            src_ip: None,
            dst_addr: None,
            dst_ia: Ia(0),
            paths: None,
            policy: Box::new(LeastHops),
            selector: Box::new(DefaultSelector),
            current_path: None,
            path_cache: PathCache::default(),
            scmp_error_handler: None,
            is_bound: false,
            is_connected: false,
            debug: false,
            timestamps: TimestampState::default(),
        };

        if let Some(network) = &socket.network {
            // get arbitrary border router
            let probe_underlay = network.topology.next_underlay_hop(INTERFACE_ANY)?;
            // determine the source address by connecting to the border router
            let src_addr = underlay::probe(&probe_underlay)?;
            socket.set_source_address(&src_addr, false);
        }

        Ok(socket)
    }

    fn set_source_address(&mut self, addr: &SocketAddr, with_port: bool) {
        if with_port {
            self.src_port = addr.port();
        }
        // Only set the address if it is not the wildcard address
        if !addr.ip().is_unspecified() {
            self.src_ip = Some(addr.ip());
        }
    }

    fn get_source_address(&self) -> Result<SocketAddr> {
        match self.src_ip {
            Some(ip) => Ok(SocketAddr::new(ip, self.src_port)),
            None => Err(Error::SrcAddrUnknown),
        }
    }

    fn bind_if_unbound(&mut self) -> Result<()> {
        if self.is_bound {
            return Ok(());
        }
        if self.network.is_none() {
            return Err(Error::NetworkUnknown);
        }
        self.bind(SocketAddr::new(self.local_addr_family.unspecified(), 0))
    }

    fn fetch_paths(&mut self, dst_ia: Ia) -> Result<PathCollection> {
        let network = self.network.as_ref().ok_or(Error::NetworkUnknown)?;
        let mut paths = path_fetch::fetch(network, dst_ia, if self.debug { FETCH_OPT_DEBUG } else { 0 })?;
        self.policy.apply(&mut paths);
        Ok(paths)
    }

    fn refresh_connected_paths(&mut self) -> Result<()> {
        let mut new_paths = self.fetch_paths(self.dst_ia)?;

        let first_is_empty = match new_paths.first() {
            None => return Err(Error::NoPaths),
            Some(p) => p.path_type == PathType::Empty,
        };
        if first_is_empty {
            if let Some(dst) = &self.dst_addr {
                if AddrFamily::of(&dst.ip()) != self.local_addr_family {
                    return Err(Error::AddrFamilyMismatch);
                }
            }
        }

        self.current_path = match &self.paths {
            Some(old) => {
                let old_current = self.current_path.and_then(|i| old.get(i)).map(|p| p as *const Path);
                new_paths.carry_over(old, old_current)
            }
            None => None,
        };
        self.paths = Some(new_paths);
        Ok(())
    }

    /// Binds the socket to an address.
    pub fn bind(&mut self, addr: SocketAddr) -> Result<()> {
        if self.is_bound {
            return Err(Error::AlreadyBound);
        }
        if AddrFamily::of(&addr.ip()) != self.local_addr_family {
            return Err(Error::AddrFamilyMismatch);
        }

        let (raw, len) = sockaddr::to_raw(&addr);
        // SAFETY: raw is a valid socket address of the given length.
        let ret = unsafe { libc::bind(self.fd, &raw as *const _ as *const libc::sockaddr, len) };
        if ret != 0 {
            let e = errno();
            return Err(match e {
                libc::EADDRINUSE => Error::AddrInUse,
                libc::EADDRNOTAVAIL => Error::AddrNotAvailable,
                _ => {
                    eprintln!("ERROR: encountered an unexpected error when binding (code: {})", e);
                    Error::Generic
                }
            });
        }

        // SAFETY: storage is plain old data, for which all zeros is a valid value.
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut storage_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        // SAFETY: storage is large enough for any address.
        let ret = unsafe { libc::getsockname(self.fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut storage_len) };
        if ret != 0 {
            eprintln!("ERROR: encountered an unexpected error after binding (code: {})", errno());
            return Err(Error::Generic);
        }
        // SAFETY: getsockname filled storage with storage_len bytes.
        let src_addr = unsafe { sockaddr::from_raw(&storage as *const _ as *const libc::sockaddr, storage_len) }
            .map_err(|_| Error::Generic)?;
        self.set_source_address(&src_addr, true);

        self.is_bound = true;
        Ok(())
    }

    /// Connects the socket to a destination. Cannot be used with networkless sockets.
    pub fn connect(&mut self, addr: SocketAddr, ia: Ia) -> Result<()> {
        if self.network.is_none() {
            return Err(Error::NetworkUnknown);
        }
        self.bind_if_unbound()?;

        let old_dst_addr = self.dst_addr;
        let old_dst_ia = self.dst_ia;

        self.dst_addr = Some(addr);
        self.dst_ia = ia;

        if let Err(e) = self.refresh_connected_paths() {
            // The paths still belong to the old destination
            self.dst_addr = old_dst_addr;
            self.dst_ia = old_dst_ia;
            return Err(e);
        }

        self.is_connected = true;
        Ok(())
    }

    /// Checks that the send flags are implemented.
    pub fn check_send_flags(flags: i32) -> Result<()> {
        if flags & IMPLEMENTED_SEND_FLAGS != flags { Err(Error::FlagNotImplemented) } else { Ok(()) }
    }

    /// Checks that the receive flags are implemented.
    pub fn check_recv_flags(flags: i32) -> Result<()> {
        if flags & IMPLEMENTED_RECV_FLAGS != flags { Err(Error::FlagNotImplemented) } else { Ok(()) }
    }

    /// Sends data to a destination. Returns the number of bytes of data sent. See [`Socket::send_msg_vectored`].
    pub fn send_msg(&mut self, data: &[u8], dst: Dest, dst_ia: Ia, path: Option<&Path>, flags: i32) -> Result<usize> {
        self.send_msg_vectored(&[IoSlice::new(data)], dst, dst_ia, path, flags)
    }

    /// Sends the data of the buffers to a destination, as one packet. Returns the number of bytes of data sent.
    ///
    /// * `dst`: where the data is sent to, see [`Dest`]. With `Dest::Connected`, `dst_ia` is ignored.
    /// * `path`: the path to use. If `None`, a suitable path is used automatically: the paths of the connection, or
    ///   for another destination the paths to it, which are fetched on the first send and cached. A networkless socket
    ///   needs an explicit path.
    ///
    /// The supported flags are `MSG_CONFIRM`, `MSG_DONTWAIT` and `MSG_MORE`. Sending does not allocate memory: the
    /// header, the path and the data are sent from where they are.
    pub fn send_msg_vectored(
        &mut self, data: &[IoSlice<'_>], dst: Dest, dst_ia: Ia, path: Option<&Path>, flags: i32,
    ) -> Result<usize> {
        if path.is_none() && self.network.is_none() {
            return Err(Error::NetworkUnknown);
        }
        Self::check_send_flags(flags)?;
        self.bind_if_unbound()?;

        let mut dst_ia = dst_ia;
        let dst_addr = match dst {
            Dest::Connected => {
                if !self.is_connected {
                    return Err(Error::NotConnected);
                }
                dst_ia = self.dst_ia;
                self.dst_addr
            }
            Dest::Addr(a) => Some(a),
            Dest::Invalid => None,
        };

        if let Some(path) = path {
            if path.dst != dst_ia {
                return Err(Error::DstMismatch);
            }
        }

        // Handle path, there are 3 different cases:
        // 1. No path was provided but destination IA matches the connected IA
        //    --> Use connected path
        // 2. No path was provided and destination IA does not match the connected IA
        //    --> Use the cached paths to the destination, which are fetched the first time
        // 3. A path was provided as an argument
        //    --> Use the provided path
        match path {
            Some(path) => self.send_path(path, data, dst_addr, flags),
            None => {
                if self.is_connected && self.dst_ia == dst_ia {
                    return self.send_connected_path(data, dst_addr, flags);
                }
                self.send_cached_path(data, dst_addr, dst_ia, flags)
            }
        }
    }

    fn send_path(&mut self, path: &Path, data: &[IoSlice<'_>], dst: Option<SocketAddr>, flags: i32) -> Result<usize> {
        let (n, time) = self.build_and_send(path, data, dst, flags)?;
        if let Some(time) = time {
            self.timestamp_record_sent(time);
        }
        Ok(n)
    }

    fn select_path(&mut self) -> Option<usize> {
        let paths = self.paths.as_ref()?;
        self.current_path = self.selector.select(paths, self.current_path);
        self.current_path
    }

    fn send_connected_path_once(&mut self, data: &[IoSlice<'_>], dst: Option<SocketAddr>, flags: i32) -> Result<usize> {
        let index = self.select_path().ok_or(Error::NoPaths)?;
        let paths = self.paths.as_ref().ok_or(Error::NoPaths)?;
        let path = paths.get(index).ok_or(Error::NoPaths)?;
        let (n, time) = self.build_and_send(path, data, dst, flags)?;
        if let Some(time) = time {
            self.timestamp_record_sent(time);
        }
        Ok(n)
    }

    fn send_connected_path(&mut self, data: &[IoSlice<'_>], dst: Option<SocketAddr>, flags: i32) -> Result<usize> {
        match self.send_connected_path_once(data, dst, flags) {
            Err(Error::PathExpired) => {
                self.refresh_connected_paths()?;
                self.send_connected_path_once(data, dst, flags)
            }
            other => other,
        }
    }

    /// Makes sure that the paths to a destination that the socket is not connected to are in the cache. They are
    /// fetched if they are not, or if they need to be refreshed.
    fn cache_paths(&mut self, dst_ia: Ia, refresh: bool) -> Result<()> {
        if !refresh && self.path_cache.get(dst_ia).is_some() {
            return Ok(());
        }
        let paths = self.fetch_paths(dst_ia)?;
        if paths.is_empty() {
            return Err(Error::NoPaths);
        }
        self.path_cache.put(dst_ia, paths);
        Ok(())
    }

    fn send_cached_path_once(
        &mut self, data: &[IoSlice<'_>], dst: Option<SocketAddr>, dst_ia: Ia, flags: i32,
    ) -> Result<usize> {
        let path = self.path_cache.peek(dst_ia).and_then(|p| p.first()).ok_or(Error::NoPaths)?;
        let (n, time) = self.build_and_send(path, data, dst, flags)?;
        if let Some(time) = time {
            self.timestamp_record_sent(time);
        }
        Ok(n)
    }

    fn send_cached_path(
        &mut self, data: &[IoSlice<'_>], dst: Option<SocketAddr>, dst_ia: Ia, flags: i32,
    ) -> Result<usize> {
        self.cache_paths(dst_ia, false)?;
        match self.send_cached_path_once(data, dst, dst_ia, flags) {
            Err(Error::PathExpired) => {
                self.cache_paths(dst_ia, true)?;
                self.send_cached_path_once(data, dst, dst_ia, flags)
            }
            other => other,
        }
    }

    /// Builds the header of the packet and sends it, followed by the path, the UDP header and the data, as the vectors
    /// of one message. Returns the number of bytes of data sent and, if bytes were sent, the time just before
    /// sending.
    fn build_and_send(
        &self, path: &Path, data: &[IoSlice<'_>], dst: Option<SocketAddr>, flags: i32,
    ) -> Result<(usize, Option<libc::timespec>)> {
        if let Some(meta) = &path.metadata {
            if meta.expiry <= now_secs() + PATH_EXPIRATION_THRESHOLD_IN_SECONDS {
                return Err(Error::PathExpired);
            }
        }

        // The header has no payload: payload_len only sets the length in the header, the payload is sent from the
        // buffers of the caller.
        let mut packet = Packet {
            flow_id: 1,
            next_hdr: self.protocol as u8,
            path_type: path.path_type as u8,
            dst_ia: path.dst,
            src_ia: path.src,
            path_hdr: if path.path_type == PathType::Empty { &[] } else { &path.raw },
            ..Default::default()
        };

        // Destination
        let dst = dst.ok_or(Error::AddrFamilyUnknown)?;
        let (dst_addr_type, raw_dst, raw_dst_len) = raw_addr(&dst.ip());
        packet.set_dst_addr(dst_addr_type, &raw_dst[..raw_dst_len]);

        // Source
        let src = self.get_source_address()?;
        let (src_addr_type, raw_src, raw_src_len) = raw_addr(&src.ip());
        packet.set_src_addr(src_addr_type, &raw_src[..raw_src_len]);

        let data_len: usize = data.iter().map(|b| b.len()).sum();
        if data_len > u16::MAX as usize {
            return Err(Error::MsgTooLarge);
        }
        if data.len() > IOV_MAX {
            return Err(Error::MsgTooLarge);
        }

        // The header of the packet is followed by the path, the header of the UDP or SCMP message and the data. They
        // are sent together as the vectors of one message, so nothing is copied or allocated. Only the vectors that
        // are used are written: the array is not initialized, which would cost more than the rest.
        let mut packet_hdr = [0u8; MAX_CMN_ADDR_HDR_LEN];
        let mut udp_hdr = [0u8; UDP_HDR_LEN];
        let mut scmp_hdr = [0u8; SCMP_HDR_LEN];
        let mut iov = [MaybeUninit::<libc::iovec>::uninit(); IOV_MAX + 3];
        let mut iov_len = 1;

        if !packet.path_hdr.is_empty() {
            iov[iov_len].write(libc::iovec {
                iov_base: packet.path_hdr.as_ptr() as *mut libc::c_void,
                iov_len: packet.path_hdr.len(),
            });
            iov_len += 1;
        }

        match self.protocol {
            Proto::Udp => {
                let udp = Udp { src_port: src.port(), dst_port: dst.port(), data_length: data_len as u16, data: &[] };
                let n = udp.serialize(&mut udp_hdr)?;
                packet.payload_len = udp.len() as u16;

                let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), Proto::Udp as u8);
                checksum.add(&udp_hdr[..n]);
                checksum.add_iov(data, data_len);
                udp_hdr[6..8].copy_from_slice(&checksum.finish().to_be_bytes());

                iov[iov_len].write(libc::iovec { iov_base: udp_hdr.as_mut_ptr() as *mut libc::c_void, iov_len: n });
                iov_len += 1;

                for buf in data {
                    iov[iov_len].write(libc::iovec { iov_base: buf.as_ptr() as *mut libc::c_void, iov_len: buf.len() });
                    iov_len += 1;
                }
            }
            Proto::Scmp => {
                if data_len < SCMP_HDR_LEN {
                    return Err(Error::PacketFieldInvalid);
                }
                packet.payload_len = data_len as u16;

                // The checksum is in the message of the caller, which is not changed. Its header is sent from a copy
                // that has the checksum, followed by the rest of the message.
                let mut copied = 0;
                for buf in data {
                    let n = buf.len().min(SCMP_HDR_LEN - copied);
                    scmp_hdr[copied..copied + n].copy_from_slice(&buf[..n]);
                    copied += n;
                }
                scmp_hdr[2..4].fill(0);
                let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), Proto::Scmp as u8);
                checksum.add(&scmp_hdr);

                let hdr_iov = iov_len;
                iov_len += 1;
                let mut skip = SCMP_HDR_LEN;
                for buf in data {
                    let rest = &buf[buf.len().min(skip)..];
                    skip -= buf.len() - rest.len();
                    checksum.add(rest);
                    iov[iov_len]
                        .write(libc::iovec { iov_base: rest.as_ptr() as *mut libc::c_void, iov_len: rest.len() });
                    iov_len += 1;
                }

                scmp_hdr[2..4].copy_from_slice(&checksum.finish().to_be_bytes());
                iov[hdr_iov].write(libc::iovec {
                    iov_base: scmp_hdr.as_mut_ptr() as *mut libc::c_void,
                    iov_len: SCMP_HDR_LEN,
                });
            }
        }

        let hdr_len = packet.serialize(&mut packet_hdr)?;
        iov[0].write(libc::iovec { iov_base: packet_hdr.as_mut_ptr() as *mut libc::c_void, iov_len: hdr_len });
        let packet_len = packet.len();

        let next_hop = match path.path_type {
            PathType::Scion => path.underlay_next_hop.ok_or(Error::Generic)?,
            PathType::Empty => dst,
        };
        if AddrFamily::of(&next_hop.ip()) != self.local_addr_family {
            return Err(Error::AddrFamilyMismatch);
        }

        let mut transmit_time = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: transmit_time is a valid timespec.
        unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut transmit_time) };

        let (mut raw, raw_len) = sockaddr::to_raw(&next_hop);
        // SAFETY: msghdr is plain old data, for which all zeros is a valid value.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = &mut raw as *mut _ as *mut libc::c_void;
        msg.msg_namelen = raw_len;
        // The first iov_len vectors are written above, the kernel only reads those.
        msg.msg_iov = iov.as_mut_ptr() as *mut libc::iovec;
        // msg_iovlen is an int on some platforms, iov_len is at most IOV_MAX + 3
        msg.msg_iovlen = iov_len as _;
        let sent = loop {
            // SAFETY: the vectors and the address are valid for the lengths passed, the kernel only reads them.
            let ret = unsafe { libc::sendmsg(self.fd, &msg, flags) };
            if ret == -1 && errno() == libc::EINTR {
                continue;
            }
            break ret;
        };

        if sent < 0 {
            let e = errno();
            return Err(match e {
                libc::EAGAIN => Error::WouldBlock,
                libc::EACCES => Error::AddrInvalid,
                libc::EOPNOTSUPP => Error::FlagNotSupported,
                libc::ENOMEM => Error::MemAllocFail,
                libc::ENOBUFS => Error::OutputQueueFull,
                libc::EMSGSIZE => Error::MsgTooLarge,
                _ => {
                    eprintln!(
                        "ERROR: encountered an unexpected error when sending packets ({}, code {})",
                        strerror(e),
                        e
                    );
                    Error::SendFail
                }
            });
        }

        if sent > 0 {
            if self.debug {
                println!("Sending packet over the following path:");
                println!("{}", path);
                println!();
            }
            if sent as usize != packet_len {
                // Packet partially transmitted
                return Err(Error::SendFail);
            }
            return Ok((data_len, Some(transmit_time)));
        }
        Ok((0, None))
    }

    /// Receives a packet. The data is written into `bufs` (truncated to their total size, `MSG_TRUNC` is then set in
    /// [`RecvMsg::msg_flags`]), the control messages of the underlying socket into `control` (only the timestamps are
    /// kept, see [`RecvMsg::controllen`]). The path the packet took is stored in `path`, if given; its buffer is
    /// reused, see [`Path::for_receiving`].
    ///
    /// The supported flags are `MSG_DONTWAIT` and `MSG_PEEK`. SCMP errors are not returned: they mark the affected
    /// paths as down and call the error handler. Receiving does not allocate memory: the headers are received in a
    /// buffer on the stack and the data directly in `bufs`.
    pub fn recv_msg(
        &mut self, bufs: &mut [IoSliceMut<'_>], mut control: Option<&mut [u8]>, flags: i32, mut path: Option<&mut Path>,
    ) -> Result<RecvMsg> {
        Self::check_recv_flags(flags)?;
        if flags & sys::MSG_ERRQUEUE != 0 {
            // The error queue holds no SCION packets, use recv_error_queue
            return Err(Error::FlagNotImplemented);
        }
        if bufs.len() > IOV_MAX {
            return Err(Error::MsgTooLarge);
        }

        let buf_len: usize = bufs.iter().map(|b| b.len()).sum();

        loop {
            // The headers are received in the head buffer and the packet continues in the buffers of the caller, so
            // the data is copied once, to the start of the buffers. An SCMP error is needed whole, even if the buffers
            // are smaller, and it fits in the head buffer.
            // Neither the head buffer nor the array of vectors is initialized, which would cost more than the rest:
            // only the vectors that are used are written, and only the bytes the kernel wrote are read.
            let mut head = MaybeUninit::<[u8; RECV_HEAD_LEN]>::uninit();
            let mut iov = [MaybeUninit::<libc::iovec>::uninit(); IOV_MAX + 1];
            iov[0].write(libc::iovec { iov_base: head.as_mut_ptr() as *mut libc::c_void, iov_len: RECV_HEAD_LEN });
            for (i, buf) in bufs.iter_mut().enumerate() {
                iov[i + 1].write(libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() });
            }

            // SAFETY: sockaddr_storage is plain old data, for which all zeros is a valid value.
            let mut underlay_addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: msghdr is plain old data, for which all zeros is a valid value.
            let mut raw_msg: libc::msghdr = unsafe { std::mem::zeroed() };
            raw_msg.msg_name = &mut underlay_addr as *mut _ as *mut libc::c_void;
            raw_msg.msg_namelen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            raw_msg.msg_iov = iov.as_mut_ptr() as *mut libc::iovec;
            raw_msg.msg_iovlen = (bufs.len() + 1) as _;
            if let Some(c) = control.as_deref_mut() {
                raw_msg.msg_control = c.as_mut_ptr() as *mut libc::c_void;
                raw_msg.msg_controllen = c.len() as _;
            }

            let received = loop {
                // SAFETY: raw_msg points to valid buffers.
                let ret = unsafe { libc::recvmsg(self.fd, &mut raw_msg, flags) };
                if ret == -1 && errno() == libc::EINTR {
                    continue;
                }
                break ret;
            };
            if received < 0 {
                let e = errno();
                if e == libc::EAGAIN {
                    return Err(Error::WouldBlock);
                }
                eprintln!("ERROR: encountered an unexpected error when receiving packets ({}, code {})", strerror(e), e);
                return Err(Error::RecvFail);
            }

            // The kernel fills the head buffer first, so it wrote its first `received` bytes (or all of it)
            let head_len = (received as usize).min(RECV_HEAD_LEN);
            // SAFETY: the first head_len bytes of the head buffer are initialized by the kernel.
            let head = unsafe { std::slice::from_raw_parts(head.as_ptr() as *const u8, head_len) };
            if let Some(msg) = self.process_received(
                bufs,
                buf_len,
                head,
                received as usize,
                &raw_msg,
                &underlay_addr,
                control.as_deref_mut(),
                path.as_deref_mut(),
            ) {
                return Ok(msg);
            }

            if flags & libc::MSG_PEEK != 0 {
                // A peek leaves the packet queued, so consume an ignored one to get to the next packet
                let mut discarded = 0u8;
                let ret = loop {
                    // SAFETY: discarded is a valid buffer of one byte.
                    let ret = unsafe {
                        libc::recv(self.fd, &mut discarded as *mut u8 as *mut libc::c_void, 1, libc::MSG_DONTWAIT)
                    };
                    if ret == -1 && errno() == libc::EINTR {
                        continue;
                    }
                    break ret;
                };
                if ret < 0 && errno() != libc::EAGAIN && errno() != libc::EWOULDBLOCK {
                    return Err(Error::RecvFail);
                }
            }
        }
    }

    /// Handles a received packet. Returns `None` if the packet is ignored.
    #[allow(clippy::too_many_arguments)]
    fn process_received(
        &mut self, bufs: &mut [IoSliceMut<'_>], buf_len: usize, head: &[u8], received_len: usize,
        raw_msg: &libc::msghdr, underlay_addr: &libc::sockaddr_storage, control: Option<&mut [u8]>,
        path: Option<&mut Path>,
    ) -> Option<RecvMsg> {
        let head_len = received_len.min(head.len());
        let packet = Packet::deserialize(&head[..head_len]).ok()?;

        // A packet that is shorter than its header announces is malformed, unless it did not fit in the buffers
        let hdr_len = packet.hdr_len();
        let truncated = raw_msg.msg_flags & libc::MSG_TRUNC != 0;
        let announced_payload_len = usize::from(packet.payload_len);
        if !truncated && received_len < hdr_len + announced_payload_len {
            return None;
        }

        // Packet is for another AS
        if self.network.as_ref().is_some_and(|network| packet.dst_ia != network.topology.ia) {
            return None;
        }

        // The part of the payload that was received, and the part of it that is in the head buffer
        let payload_len = (received_len - hdr_len).min(announced_payload_len);
        let head_payload_len = (head_len - hdr_len).min(payload_len);
        let head_payload = &packet.payload[..head_payload_len];

        // Where the data starts in the payload, and its length as the headers announce it
        let src_port: u16;
        let data_offset: usize;
        let data_len: usize;
        if packet.next_hdr == Proto::Udp as u8 {
            let udp = Udp::deserialize(head_payload).ok()?;
            if udp.len() > announced_payload_len {
                return None;
            }
            src_port = udp.src_port;
            data_offset = UDP_HDR_LEN;
            data_len = usize::from(udp.data_length);
        } else if packet.next_hdr == Proto::Scmp as u8 {
            // SCMP message
            src_port = 0; // No port on SCMP
            data_offset = 0;
            data_len = announced_payload_len;
        } else {
            return None;
        }

        // The checksum covers the whole message, so it is only verified if the message fit in the buffers. The
        // message starts in the head buffer and continues at the start of the buffers of the caller.
        if !truncated {
            let mut checksum = Checksum::new(&packet, u32::from(packet.payload_len), packet.next_hdr);
            checksum.add(head_payload);
            checksum.add_iov(bufs, payload_len - head_payload_len);
            if checksum.finish() != 0 {
                return None;
            }
        }

        // Determine sender address
        let src_ip: IpAddr = match packet.raw_src_addr() {
            raw if raw.len() == 4 => IpAddr::from(<[u8; 4]>::try_from(raw).unwrap()),
            raw if raw.len() == 16 => IpAddr::from(<[u8; 16]>::try_from(raw).unwrap()),
            _ => return None,
        };
        let sender_addr = SocketAddr::new(src_ip, src_port);

        // SCMP error received. It is in the head buffer, which is as long as an SCMP error can be.
        if packet.next_hdr == Proto::Scmp as u8 && scmp::is_error(head_payload) {
            // Mark the affected paths as down and trigger the SCMP error handler
            if self.paths.is_some() || self.scmp_error_handler.is_some() {
                // The quoted packet stays in the head buffer, the handler only reads it
                match ScmpError::deserialize(head_payload) {
                    Ok(scmp_error) => {
                        if let Some(paths) = self.paths.as_mut() {
                            paths.mark_down(&scmp_error);
                        }
                        if let Some(handler) = self.scmp_error_handler.as_mut() {
                            handler(&scmp_error);
                        }
                    }
                    Err(e) => {
                        if self.debug {
                            eprintln!(
                                "Ignoring an SCMP error message that cannot be parsed ({}, code {})",
                                e.message(),
                                e.code()
                            );
                        }
                    }
                }
            }
            return None;
        }

        // Packet has unexpected protocol
        if packet.next_hdr != self.protocol as u8 {
            return None;
        }

        // Socket is connected, but packet does not come from connected destination
        if self.is_connected {
            if packet.src_ia != self.dst_ia {
                return None;
            }
            if let Some(dst) = &self.dst_addr {
                if !sockaddr_eq(self.protocol, dst, &sender_addr) {
                    return None;
                }
            }
        }

        // Set source address of socket to destination address of packet if not known yet
        if self.src_ip.is_none() {
            let dst_ip = match packet.dst_addr_type {
                ADDR_TYPE_T4IP => Some(IpAddr::from(<[u8; 4]>::try_from(&packet.raw_dst_addr[..4]).unwrap())),
                ADDR_TYPE_T16IP => Some(IpAddr::from(packet.raw_dst_addr)),
                _ => None,
            };
            if let Some(ip) = dst_ip {
                self.set_source_address(&SocketAddr::new(ip, 0), false);
            }
        }

        // The data that was received, and the part of it that is in the head buffer
        let received_data_len = (payload_len - data_offset).min(data_len);
        let head_data_len = (head_payload_len - data_offset).min(received_data_len);
        let head_data = &head_payload[data_offset..data_offset + head_data_len];
        let recv_len = move_data_to_iov(bufs, buf_len, head_data, received_data_len - head_data_len);

        let mut msg_flags = raw_msg.msg_flags & !libc::MSG_TRUNC;
        if recv_len < data_len {
            msg_flags |= libc::MSG_TRUNC;
        }

        let controllen = match control {
            Some(c) => remove_unimplemented_control_messages(c, raw_msg.msg_controllen as usize),
            None => 0,
        };

        if let Some(path) = path {
            let path_type = PathType::from_u8(packet.path_type).unwrap_or(PathType::Scion);
            path.set_raw(packet.src_ia, packet.dst_ia, path_type, packet.path_hdr);
            // SAFETY: the kernel filled the address with msg_namelen bytes.
            path.underlay_next_hop = unsafe {
                sockaddr::from_raw(underlay_addr as *const _ as *const libc::sockaddr, raw_msg.msg_namelen)
            }
            .ok();
        }

        Some(RecvMsg { len: recv_len, src: sender_addr, src_ia: packet.src_ia, msg_flags, controllen })
    }

    /// Receives a message from the error queue of the underlying socket, where the kernel puts the transmit
    /// timestamps. The message is returned as the kernel provides it, without the sender IA and the path. Returns
    /// the number of bytes of data and of control messages.
    pub fn recv_error_queue(&self, control: &mut [u8], flags: i32) -> Result<(usize, usize)> {
        // SAFETY: msghdr is plain old data, for which all zeros is a valid value.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
        msg.msg_controllen = control.len() as _;
        // SAFETY: msg points to a valid control buffer.
        let n = unsafe { self.recv_error_queue_raw(&mut msg, flags)? };
        Ok((n, msg.msg_controllen as usize))
    }

    /// Receives a message from the error queue into a raw message.
    ///
    /// # Safety
    /// All pointers of `msg` must be valid for the lengths they come with.
    pub unsafe fn recv_error_queue_raw(&self, msg: *mut libc::msghdr, flags: i32) -> Result<usize> {
        if !cfg!(target_os = "linux") {
            let _ = (msg, flags);
            return Err(Error::NotSupported);
        }
        let ret = loop {
            // SAFETY: guaranteed by the caller.
            let ret = unsafe { libc::recvmsg(self.fd, msg, flags) };
            if ret == -1 && errno() == libc::EINTR {
                continue;
            }
            break ret;
        };
        if ret < 0 {
            let e = errno();
            if e == libc::EAGAIN {
                return Err(Error::WouldBlock);
            }
            eprintln!("ERROR: encountered an unexpected error when receiving packets ({}, code {})", strerror(e), e);
            return Err(Error::RecvFail);
        }
        Ok(ret as usize)
    }

    /// Gets a socket option of the underlying socket. Returns the length of the value.
    pub fn get_opt(&self, level: i32, name: i32, value: &mut [u8]) -> Result<usize> {
        let mut len = value.len() as libc::socklen_t;
        // SAFETY: value is valid for len bytes.
        let ret = unsafe { libc::getsockopt(self.fd, level, name, value.as_mut_ptr() as *mut libc::c_void, &mut len) };
        if ret == -1 {
            let e = errno();
            return Err(match e {
                libc::EFAULT => Error::BufTooSmall,
                libc::EINVAL | libc::ENOPROTOOPT => Error::SockOptInvalid,
                _ => {
                    eprintln!(
                        "ERROR: encountered an unexpected error when getting socket option ({}, code {})",
                        strerror(e),
                        e
                    );
                    Error::Generic
                }
            });
        }
        Ok(len as usize)
    }

    /// Sets a socket option of the underlying socket.
    pub fn set_opt(&mut self, level: i32, name: i32, value: &[u8]) -> Result<()> {
        // SAFETY: value is valid for its length.
        let ret = unsafe {
            libc::setsockopt(self.fd, level, name, value.as_ptr() as *const libc::c_void, value.len() as libc::socklen_t)
        };
        if ret == -1 {
            let e = errno();
            return Err(match e {
                libc::EFAULT => Error::BufTooSmall,
                libc::EINVAL | libc::ENOPROTOOPT => Error::SockOptInvalid,
                _ => {
                    eprintln!(
                        "ERROR: encountered an unexpected error when setting socket option ({}, code {})",
                        strerror(e),
                        e
                    );
                    Error::Generic
                }
            });
        }
        if level == libc::SOL_SOCKET && name == SO_TIMESTAMPING && value.len() >= std::mem::size_of::<i32>() {
            let flags = i32::from_ne_bytes(value[..4].try_into().unwrap());
            self.timestamp_flags_changed(flags);
        }
        Ok(())
    }

    /// Whether the debug output is enabled.
    pub fn debug(&self) -> bool {
        self.debug
    }

    /// Enables or disables the debug output (the socket option `SCION_SO_DEBUG`).
    pub fn set_debug(&mut self, debug: bool) {
        self.debug = debug;
    }

    /// Whether the socket is bound.
    pub fn is_bound(&self) -> bool {
        self.is_bound
    }

    /// The address of the socket. Fails with [`Error::NotBound`] if the socket is not bound and with
    /// [`Error::SrcAddrUnknown`] if the source address could not be determined yet.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        if !self.is_bound {
            return Err(Error::NotBound);
        }
        self.get_source_address()
    }

    /// The IA of the socket. Fails with [`Error::NetworkUnknown`] for a networkless socket.
    pub fn local_ia(&self) -> Result<Ia> {
        self.network.as_ref().map(|n| n.topology.ia).ok_or(Error::NetworkUnknown)
    }

    /// The file descriptor of the underlying system socket.
    pub fn as_raw_fd(&self) -> RawFd {
        self.fd
    }

    /// The socket type including the flags it was created with.
    pub fn sock_type(&self) -> i32 {
        self.sock_type
    }

    /// The protocol of the socket.
    pub fn protocol(&self) -> Proto {
        self.protocol
    }

    /// The address family of the socket.
    pub fn addr_family(&self) -> AddrFamily {
        self.local_addr_family
    }

    /// The network of the socket.
    pub fn network(&self) -> Option<&Network> {
        self.network.as_ref()
    }

    /// Whether the socket is connected.
    pub fn is_connected(&self) -> bool {
        self.is_connected
    }

    /// The paths of a connected socket.
    pub fn paths(&self) -> Option<&PathCollection> {
        self.paths.as_ref()
    }

    /// The paths of a connected socket (mutable).
    pub fn paths_mut(&mut self) -> Option<&mut PathCollection> {
        self.paths.as_mut()
    }

    /// The index in [`Socket::paths`] of the path that was used last.
    pub fn current_path_index(&self) -> Option<usize> {
        self.current_path
    }

    /// Sets the path selection policy of the socket. Paths of a connected socket are fetched again, the cached paths
    /// to other destinations are dropped.
    pub fn set_policy(&mut self, policy: Box<dyn PathPolicy>) -> Result<()> {
        self.policy = policy;
        // The cached paths were chosen by the old policy
        self.path_cache.clear();
        if self.is_connected { self.refresh_connected_paths() } else { Ok(()) }
    }

    /// Sets the path selector of the socket. A connected socket uses it to choose the path of each packet. A new
    /// socket has a default selector that keeps using the current path for as long as possible.
    pub fn set_selector(&mut self, selector: Box<dyn PathSelector>) {
        self.selector = selector;
    }

    /// Sets the SCMP error handler that is called when an SCMP error is received by the socket.
    pub fn set_scmp_error_handler(&mut self, handler: Option<ScmpErrorHandler>) {
        self.scmp_error_handler = handler;
    }

    /// Closes the socket.
    pub fn close(self) {
        drop(self);
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // We can ignore errors here because the file descriptor is closed for sure
            // SAFETY: the descriptor is owned by the socket.
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socket")
            .field("fd", &self.fd)
            .field("protocol", &self.protocol)
            .field("is_bound", &self.is_bound)
            .field("is_connected", &self.is_connected)
            .finish()
    }
}

#[cfg(test)]
#[path = "socket_fixture.rs"]
pub(crate) mod test_fixture;

#[cfg(test)]
#[path = "socket_tests.rs"]
mod tests;
