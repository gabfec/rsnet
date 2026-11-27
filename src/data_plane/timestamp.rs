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

//! Timestamps of sent and received packets.
//!
//! The kernel can timestamp the packets of a socket when they arrive and leave. A program asks for this with
//! [`Socket::set_timestamp_level`], or on Linux directly with the socket option `SO_TIMESTAMPING`, and reads the
//! timestamps of received packets from the control messages of [`Socket::recv_msg`]. This module picks the
//! timestamps out of the control messages and falls back to the clock of the program if the kernel provided none.

use std::mem;
use std::time::Duration;

use crate::data_plane::socket::Socket;
use crate::error::{Error, Result};

/// The clock a timestamp was taken with. A higher level is closer to the moment the packet was on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum TimestampLevel {
    /// Taken in user space with the system clock.
    User = 0,
    /// Taken by the kernel with the system clock when the packet enters or leaves the network stack. Only available
    /// on Linux.
    Kernel = 1,
    /// Taken by the network card with its own clock, the PTP hardware clock. This clock is not related to the system
    /// time. Only the difference of two hardware timestamps of the same network card is meaningful.
    Hardware = 2,
}

/// A timestamp together with the clock it was taken with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timestamp {
    pub level: TimestampLevel,
    /// The time since the epoch of the clock the timestamp was taken with.
    pub time: Duration,
}

pub(crate) const SO_TIMESTAMPING: i32 = 37;
pub(crate) const SCM_TIMESTAMPING: i32 = SO_TIMESTAMPING;
#[cfg(target_os = "linux")]
const IP_RECVERR: i32 = 11;
#[cfg(target_os = "linux")]
const IPV6_RECVERR: i32 = 25;
#[cfg(target_os = "linux")]
const SCM_TSTAMP_SND: u32 = 0;
#[cfg(target_os = "linux")]
const SO_EE_ORIGIN_TIMESTAMPING: u8 = 4;

/// The size of the `struct scm_timestamping` of the kernel: three timespecs.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const SCM_TIMESTAMPING_LEN: usize = 3 * mem::size_of::<libc::timespec>();

/// The size of a buffer for the control messages of a message from the error queue.
#[cfg(target_os = "linux")]
const ERROR_QUEUE_CONTROL_LEN: usize = 256;

/// What the socket knows about the timestamps of the kernel.
#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct TimestampState {
    /// The value of the socket option SO_TIMESTAMPING, which says how the kernel timestamps the packets.
    flags: i32,
    /// The id the kernel gives to the next sent packet.
    next_id: u32,
    /// The packet that was sent last.
    last_sent: Option<LastSent>,
}

#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct LastSent {
    /// The time taken in user space just before the packet was sent.
    user_time: libc::timespec,
    /// The id the kernel gave to the packet to match it to its timestamp, only if the kernel gives ids to packets.
    id: Option<u32>,
    /// The timestamps of the kernel, once they were read from the error queue: (kernel, hardware).
    kernel: Option<(libc::timespec, libc::timespec)>,
}

/// A control message of a message.
pub(crate) struct Cmsg<'a> {
    pub level: i32,
    pub ty: i32,
    pub data: &'a [u8],
}

const CMSG_HDR_LEN: usize = mem::size_of::<libc::cmsghdr>();

fn cmsg_align(len: usize) -> usize {
    let a = mem::size_of::<usize>();
    (len + a - 1) & !(a - 1)
}

/// The space a control message with `data_len` bytes of data takes in a control buffer (`CMSG_SPACE`).
pub(crate) fn cmsg_space(data_len: usize) -> usize {
    cmsg_align(CMSG_HDR_LEN) + cmsg_align(data_len)
}

/// Iterates over the control messages of a control buffer.
pub(crate) fn cmsgs(buf: &[u8]) -> impl Iterator<Item = (usize, usize, Cmsg<'_>)> {
    // Yields (offset, space, message)
    let mut offset = 0usize;
    std::iter::from_fn(move || {
        if offset + CMSG_HDR_LEN > buf.len() {
            return None;
        }
        // SAFETY: the header lies within the buffer, read_unaligned does not need alignment.
        let hdr: libc::cmsghdr = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const libc::cmsghdr) };
        let len = hdr.cmsg_len as usize;
        if len < CMSG_HDR_LEN {
            return None;
        }
        let data_start = offset + cmsg_align(CMSG_HDR_LEN);
        let end = std::cmp::min(offset + len, buf.len());
        let data = if data_start <= end { &buf[data_start..end] } else { &buf[end..end] };
        let msg = Cmsg { level: hdr.cmsg_level, ty: hdr.cmsg_type, data };
        let this_offset = offset;
        let space = cmsg_align(len);
        offset += space;
        Some((this_offset, space, msg))
    })
}

#[cfg(target_os = "linux")]
fn read_timespecs(data: &[u8]) -> Option<[libc::timespec; 3]> {
    if data.len() < SCM_TIMESTAMPING_LEN {
        return None;
    }
    let mut out = [libc::timespec { tv_sec: 0, tv_nsec: 0 }; 3];
    // SAFETY: the data holds at least three timespecs; timespec is plain old data.
    unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), out.as_mut_ptr() as *mut u8, SCM_TIMESTAMPING_LEN) };
    Some(out)
}

/// Finds the timestamps of a packet in the control messages of its message.
#[cfg(target_os = "linux")]
fn find_kernel_timestamps(control: &[u8]) -> Option<[libc::timespec; 3]> {
    cmsgs(control)
        .filter(|(_, _, c)| c.level == libc::SOL_SOCKET && c.ty == SCM_TIMESTAMPING)
        .find_map(|(_, _, c)| read_timespecs(c.data))
}

#[cfg(target_os = "linux")]
fn is_set(t: &libc::timespec) -> bool {
    t.tv_sec != 0 || t.tv_nsec != 0
}

fn to_duration(t: &libc::timespec) -> Duration {
    Duration::new(t.tv_sec.max(0) as u64, t.tv_nsec.clamp(0, 999_999_999) as u32)
}

#[cfg(target_os = "linux")]
/// The level of the timestamps the kernel is asked for with the flags of the socket option SO_TIMESTAMPING.
fn level_of(flags: i32) -> TimestampLevel {
    let flags = flags as u32;
    if flags & (libc::SOF_TIMESTAMPING_RX_HARDWARE | libc::SOF_TIMESTAMPING_TX_HARDWARE) != 0 {
        TimestampLevel::Hardware
    } else if flags & (libc::SOF_TIMESTAMPING_RX_SOFTWARE | libc::SOF_TIMESTAMPING_TX_SOFTWARE) != 0 {
        TimestampLevel::Kernel
    } else {
        TimestampLevel::User
    }
}

#[cfg(target_os = "linux")]
/// Selects the best timestamp the kernel provided that is not above `max_level`.
fn select_timestamp(kernel: &libc::timespec, hardware: &libc::timespec, max_level: TimestampLevel) -> Option<Timestamp> {
    if max_level >= TimestampLevel::Hardware && is_set(hardware) {
        return Some(Timestamp { level: TimestampLevel::Hardware, time: to_duration(hardware) });
    }
    if max_level >= TimestampLevel::Kernel && is_set(kernel) {
        return Some(Timestamp { level: TimestampLevel::Kernel, time: to_duration(kernel) });
    }
    None
}

#[cfg(target_os = "linux")]
/// Finds the id of the packet in the control messages of a message from the error queue, if the message is the
/// timestamp of a sent packet.
fn find_transmit_id(control: &[u8]) -> Option<u32> {
    for (_, _, c) in cmsgs(control) {
        let is_error = (c.level == libc::IPPROTO_IP && c.ty == IP_RECVERR)
            || (c.level == libc::IPPROTO_IPV6 && c.ty == IPV6_RECVERR);
        if !is_error || c.data.len() < mem::size_of::<libc::sock_extended_err>() {
            continue;
        }
        // SAFETY: the length was checked; sock_extended_err is plain old data.
        let err: libc::sock_extended_err =
            unsafe { std::ptr::read_unaligned(c.data.as_ptr() as *const libc::sock_extended_err) };
        if err.ee_origin == SO_EE_ORIGIN_TIMESTAMPING && err.ee_info == SCM_TSTAMP_SND {
            return Some(err.ee_data);
        }
    }
    None
}

#[cfg(target_os = "linux")]
/// The kernel timestamps the sent packets and gives them ids if both are asked for.
fn has_packet_ids(flags: i32) -> bool {
    let flags = flags as u32;
    flags & (libc::SOF_TIMESTAMPING_TX_SOFTWARE | libc::SOF_TIMESTAMPING_TX_HARDWARE) != 0
        && flags & libc::SOF_TIMESTAMPING_OPT_ID != 0
}

fn now_realtime() -> Result<libc::timespec> {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: t is a valid timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut t) } != 0 {
        return Err(Error::Generic);
    }
    Ok(t)
}

#[cfg(target_os = "linux")]
fn now_monotonic_ms() -> i64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: t is a valid timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) };
    t.tv_sec as i64 * 1000 + t.tv_nsec as i64 / 1_000_000
}

#[cfg(target_os = "linux")]
impl Socket {
    /// Sets the level of timestamps the kernel provides for the packets of the socket.
    ///
    /// `TimestampLevel::User` asks for none, the timestamps are then taken in user space. This sets the socket option
    /// `SO_TIMESTAMPING`, which replaces its previous value. Returns [`Error::NotSupported`] if the platform cannot
    /// provide the level.
    pub fn set_timestamp_level(&mut self, level: TimestampLevel) -> Result<()> {
        // The ids of the sent packets let get_tx_timestamp() match a timestamp to its packet. The kernel does not
        // queue a copy of the sent packet with its timestamp, which is not needed and uses memory until it is read.
        let mut flags: u32 = 0;
        if level >= TimestampLevel::Kernel {
            flags |= libc::SOF_TIMESTAMPING_SOFTWARE
                | libc::SOF_TIMESTAMPING_RX_SOFTWARE
                | libc::SOF_TIMESTAMPING_TX_SOFTWARE
                | libc::SOF_TIMESTAMPING_OPT_ID
                | libc::SOF_TIMESTAMPING_OPT_TSONLY;
        }
        if level >= TimestampLevel::Hardware {
            flags |= libc::SOF_TIMESTAMPING_RAW_HARDWARE
                | libc::SOF_TIMESTAMPING_RX_HARDWARE
                | libc::SOF_TIMESTAMPING_TX_HARDWARE;
        }
        let flags = flags as i32;
        self.set_opt(libc::SOL_SOCKET, SO_TIMESTAMPING, &flags.to_ne_bytes())
    }

    /// Gets the timestamp of a received packet from the control messages of the message it was received with.
    ///
    /// Returns the best timestamp the kernel provided that is not above the level of the socket. If there is none,
    /// the current time with the level `User`.
    pub fn get_rx_timestamp(&self, control: &[u8]) -> Result<Timestamp> {
        // The kernel returns the timestamp of the system clock first and the one of the hardware clock last. The one
        // in between is deprecated.
        let level = level_of(self.timestamps.flags);
        if level > TimestampLevel::User {
            if let Some(ts) = find_kernel_timestamps(control) {
                if let Some(t) = select_timestamp(&ts[0], &ts[2], level) {
                    return Ok(t);
                }
            }
        }
        Ok(Timestamp { level: TimestampLevel::User, time: to_duration(&now_realtime()?) })
    }

    /// Gets the timestamp of the packet that was sent last on the socket.
    ///
    /// `timeout_ms` is the time to wait for the kernel timestamp, which is only available after the packet left the
    /// network stack. Returns [`Error::NoTimestamp`] if no packet was sent on the socket, and
    /// [`Error::SockOptInvalid`] if the socket option `SO_TIMESTAMPING` asks for timestamps of sent packets without
    /// `SOF_TIMESTAMPING_OPT_ID`.
    pub fn get_tx_timestamp(&mut self, timeout_ms: i32) -> Result<Timestamp> {
        if self.timestamps.last_sent.is_none() {
            return Err(Error::NoTimestamp);
        }
        let flags = self.timestamps.flags;

        // Without the numbering, the kernel timestamp cannot be matched to the packet.
        if flags as u32 & (libc::SOF_TIMESTAMPING_TX_SOFTWARE | libc::SOF_TIMESTAMPING_TX_HARDWARE) != 0
            && flags as u32 & libc::SOF_TIMESTAMPING_OPT_ID == 0
        {
            return Err(Error::SockOptInvalid);
        }

        let level = level_of(flags);
        let has_id = self.timestamps.last_sent.as_ref().is_some_and(|l| l.id.is_some());
        if level > TimestampLevel::User && has_id {
            if self.timestamps.last_sent.as_ref().is_some_and(|l| l.kernel.is_none()) {
                self.read_transmit_timestamp(timeout_ms)?;
            }
            if let Some((kernel, hardware)) = self.timestamps.last_sent.as_ref().and_then(|l| l.kernel) {
                if let Some(t) = select_timestamp(&kernel, &hardware, level) {
                    return Ok(t);
                }
            }
        }

        // The kernel provided no timestamp
        let last = self.timestamps.last_sent.as_ref().unwrap();
        Ok(Timestamp { level: TimestampLevel::User, time: to_duration(&last.user_time) })
    }

    /// Updates what the library knows about the timestamping of the socket after the socket option SO_TIMESTAMPING
    /// was set.
    pub(crate) fn timestamp_flags_changed(&mut self, flags: i32) {
        // The kernel starts numbering the sent packets from zero when the numbering is switched on. Without it, the
        // timestamps of the packets that nobody read are not needed any more, and would be taken for new ones.
        let had_ids = self.timestamps.flags as u32 & libc::SOF_TIMESTAMPING_OPT_ID != 0;
        let has_ids = flags as u32 & libc::SOF_TIMESTAMPING_OPT_ID != 0;
        if had_ids != has_ids {
            self.drain_error_queue();
            self.timestamps.next_id = 0;
            if let Some(last) = self.timestamps.last_sent.as_mut() {
                last.id = None;
            }
        }
        self.timestamps.flags = flags;
    }

    /// Records the time before a packet was sent on the socket and, if the kernel gives the packets ids, its id.
    pub(crate) fn timestamp_record_sent(&mut self, time: libc::timespec) {
        let id = if has_packet_ids(self.timestamps.flags) {
            let id = self.timestamps.next_id;
            self.timestamps.next_id = id.wrapping_add(1);
            Some(id)
        } else {
            None
        };
        self.timestamps.last_sent = Some(LastSent { user_time: time, id, kernel: None });
    }

    /// Reads the messages of the error queue of the socket, until there is none left or the one of the last sent
    /// packet was read. The kernel reports the timestamp of every packet there, also those that nobody asks for.
    fn read_transmit_timestamp(&mut self, timeout_ms: i32) -> Result<()> {
        let start = now_monotonic_ms();
        let want_id = match self.timestamps.last_sent.as_ref().and_then(|l| l.id) {
            Some(id) => id,
            None => return Ok(()),
        };

        loop {
            let elapsed = now_monotonic_ms() - start;
            let remaining = (i64::from(timeout_ms) - elapsed).max(0) as i32;

            // The error queue is not selected for reading, only for errors.
            let mut pfd = libc::pollfd { fd: self.fd, events: 0, revents: 0 };
            // SAFETY: pfd is a valid pollfd.
            let ret = unsafe { libc::poll(&mut pfd, 1, remaining) };
            if ret < 0 {
                if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(Error::Generic);
            }
            if ret == 0 {
                // No timestamp in time
                return Ok(());
            }
            if pfd.revents & (libc::POLLNVAL | libc::POLLHUP) != 0 {
                return Err(Error::RecvFail);
            }

            let mut control = [0u8; ERROR_QUEUE_CONTROL_LEN];
            match self.recv_error_queue(&mut control, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) {
                Err(Error::WouldBlock) => {
                    // The error is not in the queue, but an error of the socket. Clear it, or poll returns right
                    // away again.
                    let mut err: i32 = 0;
                    let mut len = mem::size_of::<i32>() as libc::socklen_t;
                    // SAFETY: err and len are valid for the call.
                    unsafe {
                        libc::getsockopt(
                            self.fd,
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            &mut err as *mut i32 as *mut libc::c_void,
                            &mut len,
                        )
                    };
                    continue;
                }
                Err(e) => return Err(e),
                Ok((_, controllen)) => {
                    let control = &control[..controllen];
                    let (Some(id), Some(ts)) = (find_transmit_id(control), find_kernel_timestamps(control)) else {
                        continue;
                    };
                    // A message with another id is the timestamp of another packet.
                    if id == want_id {
                        if let Some(last) = self.timestamps.last_sent.as_mut() {
                            last.kernel = Some((ts[0], ts[2]));
                        }
                        return Ok(());
                    }
                }
            }
        }
    }

    /// Removes the timestamps of sent packets that nobody read from the error queue.
    fn drain_error_queue(&mut self) {
        let mut control = [0u8; ERROR_QUEUE_CONTROL_LEN];
        while self.recv_error_queue(&mut control, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT).is_ok() {}
    }
}

#[cfg(target_os = "linux")]
/// Enables or disables hardware timestamping for a network interface.
///
/// This changes the configuration of the interface for all programs. It needs the privilege to administer the
/// network, [`Error::PermissionDenied`] is returned without it. Fails with [`Error::NotSupported`] if the platform
/// or the network card has no hardware timestamping, and with [`Error::AddrNotAvailable`] if there is no such
/// interface.
pub fn set_hwtimestamping(ifname: &str, enable: bool) -> Result<()> {
    if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ || ifname.as_bytes().contains(&0) {
        return Err(Error::AddrNotAvailable);
    }

    // The driver may change the filter to the closest one it supports.
    let mut config = libc::hwtstamp_config {
        flags: 0,
        tx_type: if enable { libc::HWTSTAMP_TX_ON } else { libc::HWTSTAMP_TX_OFF } as i32,
        rx_filter: if enable { libc::HWTSTAMP_FILTER_ALL } else { libc::HWTSTAMP_FILTER_NONE } as i32,
    };

    // SAFETY: ifreq is plain old data, for which all zeros is a valid value.
    let mut request: libc::ifreq = unsafe { mem::zeroed() };
    for (dst, src) in request.ifr_name.iter_mut().zip(ifname.bytes()) {
        *dst = src as libc::c_char;
    }
    request.ifr_ifru.ifru_data = &mut config as *mut _ as *mut libc::c_char;

    // Any socket can be used to reach the interface.
    // SAFETY: plain syscall.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd == -1 {
        return Err(Error::Generic);
    }
    // SAFETY: fd is valid and request points to valid memory for the ioctl.
    let ret = unsafe { libc::ioctl(fd, libc::SIOCSHWTSTAMP as _, &mut request) };
    let error = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    // SAFETY: fd is valid.
    unsafe { libc::close(fd) };

    if ret == -1 {
        return Err(match error {
            libc::ENODEV => Error::AddrNotAvailable,
            libc::EPERM | libc::EACCES => Error::PermissionDenied,
            libc::EOPNOTSUPP | libc::EINVAL | libc::ERANGE => Error::NotSupported,
            _ => Error::Generic,
        });
    }
    Ok(())
}

/// Only Linux provides timestamps of the kernel, on the other platforms they are taken in user space.
#[cfg(not(target_os = "linux"))]
impl Socket {
    /// Sets the level of timestamps. Only `TimestampLevel::User` is supported on this platform.
    pub fn set_timestamp_level(&mut self, level: TimestampLevel) -> Result<()> {
        if level == TimestampLevel::User { Ok(()) } else { Err(Error::NotSupported) }
    }

    /// Gets the timestamp of a received packet, which is the current time with the level `User`.
    pub fn get_rx_timestamp(&self, _control: &[u8]) -> Result<Timestamp> {
        Ok(Timestamp { level: TimestampLevel::User, time: to_duration(&now_realtime()?) })
    }

    /// Gets the timestamp of the packet that was sent last on the socket, taken in user space.
    pub fn get_tx_timestamp(&mut self, _timeout_ms: i32) -> Result<Timestamp> {
        match self.timestamps.last_sent.as_ref() {
            Some(last) => Ok(Timestamp { level: TimestampLevel::User, time: to_duration(&last.user_time) }),
            None => Err(Error::NoTimestamp),
        }
    }

    pub(crate) fn timestamp_flags_changed(&mut self, flags: i32) {
        self.timestamps.flags = flags;
    }

    pub(crate) fn timestamp_record_sent(&mut self, time: libc::timespec) {
        self.timestamps.last_sent = Some(LastSent { user_time: time, id: None, kernel: None });
    }
}

/// Enables or disables hardware timestamping for a network interface. Only available on Linux.
#[cfg(not(target_os = "linux"))]
pub fn set_hwtimestamping(_ifname: &str, _enable: bool) -> Result<()> {
    Err(Error::NotSupported)
}

#[cfg(all(test, target_os = "linux"))]
#[path = "timestamp_tests.rs"]
mod tests;
