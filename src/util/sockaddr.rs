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

//! Conversions between `std::net::SocketAddr` and the C `struct sockaddr`.

use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::error::{Error, Result};

/// Converts a socket address to a `sockaddr_storage` and returns it together with the length of the address.
pub fn to_raw(addr: &SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: sockaddr_storage is plain old data, for which all zeros is a valid value.
    let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(a) => {
            let raw = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                #[cfg(any(target_os = "macos", target_os = "ios", target_os = "espidf"))]
                sin_len: mem::size_of::<libc::sockaddr_in>() as u8,
                sin_port: a.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(a.ip().octets()) },
                sin_zero: [0; 8],
            };
            // SAFETY: sockaddr_storage is large enough and sufficiently aligned for a sockaddr_in.
            unsafe { *(&mut storage as *mut _ as *mut libc::sockaddr_in) = raw };
            mem::size_of::<libc::sockaddr_in>()
        }
        SocketAddr::V6(a) => {
            let raw = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                #[cfg(any(target_os = "macos", target_os = "ios", target_os = "espidf"))]
                sin6_len: mem::size_of::<libc::sockaddr_in6>() as u8,
                sin6_port: a.port().to_be(),
                sin6_flowinfo: a.flowinfo(),
                sin6_addr: libc::in6_addr { s6_addr: a.ip().octets() },
                sin6_scope_id: a.scope_id(),
            };
            // SAFETY: sockaddr_storage is large enough and sufficiently aligned for a sockaddr_in6.
            unsafe { *(&mut storage as *mut _ as *mut libc::sockaddr_in6) = raw };
            mem::size_of::<libc::sockaddr_in6>()
        }
    };
    (storage, len as libc::socklen_t)
}

/// Converts a raw socket address to a `SocketAddr`.
///
/// # Safety
/// `addr` must point to at least `len` readable bytes.
pub unsafe fn from_raw(addr: *const libc::sockaddr, len: libc::socklen_t) -> Result<SocketAddr> {
    if addr.is_null() || (len as usize) < mem::size_of::<libc::sa_family_t>() {
        return Err(Error::AddrInvalid);
    }
    // SAFETY: the caller guarantees that the address is readable and we checked that the family is.
    let family = unsafe { (*addr).sa_family } as i32;
    match family {
        libc::AF_INET => {
            if (len as usize) < mem::size_of::<libc::sockaddr_in>() {
                return Err(Error::AddrInvalid);
            }
            // SAFETY: the length was checked above; read_unaligned does not require alignment.
            let a = unsafe { std::ptr::read_unaligned(addr as *const libc::sockaddr_in) };
            Ok(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(a.sin_addr.s_addr.to_ne_bytes())),
                u16::from_be(a.sin_port),
            ))
        }
        libc::AF_INET6 => {
            if (len as usize) < mem::size_of::<libc::sockaddr_in6>() {
                return Err(Error::AddrInvalid);
            }
            // SAFETY: the length was checked above; read_unaligned does not require alignment.
            let a = unsafe { std::ptr::read_unaligned(addr as *const libc::sockaddr_in6) };
            Ok(SocketAddr::V6(std::net::SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                a.sin6_flowinfo,
                a.sin6_scope_id,
            )))
        }
        _ => Err(Error::AddrFamilyUnknown),
    }
}

/// Copies a socket address into a caller provided buffer like `getsockname` does: at most `*len` bytes are
/// written and `*len` is set to the full size of the address.
///
/// # Safety
/// `buf` must point to at least `*len` writable bytes, and `len` must be valid.
pub unsafe fn write_raw(addr: &SocketAddr, buf: *mut libc::sockaddr, len: *mut libc::socklen_t) {
    let (storage, full_len) = to_raw(addr);
    // SAFETY: guaranteed by the caller.
    unsafe {
        let n = std::cmp::min(*len, full_len) as usize;
        std::ptr::copy_nonoverlapping(&storage as *const _ as *const u8, buf as *mut u8, n);
        *len = full_len;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4_round_trip() {
        let a: SocketAddr = "127.0.0.100:30041".parse().unwrap();
        let (raw, len) = to_raw(&a);
        assert_eq!(len as usize, mem::size_of::<libc::sockaddr_in>());
        let back = unsafe { from_raw(&raw as *const _ as *const libc::sockaddr, len) }.unwrap();
        assert_eq!(a, back);
    }

    #[test]
    fn v6_round_trip() {
        let a: SocketAddr = "[fd00:f00d:cafe::7f00:55]:1234".parse().unwrap();
        let (raw, len) = to_raw(&a);
        assert_eq!(len as usize, mem::size_of::<libc::sockaddr_in6>());
        let back = unsafe { from_raw(&raw as *const _ as *const libc::sockaddr, len) }.unwrap();
        assert_eq!(a, back);
    }

    #[test]
    fn too_short_is_invalid() {
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let (raw, _) = to_raw(&a);
        let r = unsafe { from_raw(&raw as *const _ as *const libc::sockaddr, 4) };
        assert_eq!(r.unwrap_err(), Error::AddrInvalid);
    }
}
