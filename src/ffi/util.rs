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

//! C API: IA and address helpers and error strings.

use std::ffi::{CStr, CString, c_char, c_int};
use std::mem;
use std::net::IpAddr;

use crate::addr::{self, AddrFamily};
use crate::error::{self, Error};
use crate::ia::Ia;
use crate::util::sockaddr;

/// Prints with the C standard library, so that the output is ordered with the output of C code.
fn c_print(s: &str) {
    if let Ok(s) = CString::new(s) {
        // SAFETY: the format string and the argument are valid C strings.
        unsafe { libc::printf(c"%s".as_ptr(), s.as_ptr()) };
    }
}

/// Returns the string representation of an error.
#[unsafe(no_mangle)]
pub extern "C" fn scion_strerror(err: c_int) -> *const c_char {
    error::strerror(err).as_ptr()
}

/// Parses an IA string.
///
/// # Safety
/// `str` must point to `len` readable bytes and `ia` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_ia_parse(str: *const c_char, len: usize, ia: *mut u64) -> c_int {
    debug_assert!(!str.is_null() && !ia.is_null());
    // SAFETY: the buffer is readable according to the contract.
    let bytes = unsafe { std::slice::from_raw_parts(str as *const u8, len) };
    let Ok(s) = std::str::from_utf8(bytes) else { return Error::InvalidIsdAsStr.code() };
    match Ia::parse(s) {
        Ok(parsed) => {
            // SAFETY: ia is writable according to the contract.
            unsafe { *ia = parsed.0 };
            0
        }
        Err(e) => e.code(),
    }
}

/// Gets the string representation of an IA.
///
/// # Safety
/// `buf` must point to `buflen` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_ia_str(ia: u64, buf: *mut c_char, buflen: usize) -> c_int {
    let s = Ia(ia).to_string();
    if buflen < s.len() + 1 {
        return Error::BufTooSmall.code();
    }
    // SAFETY: the buffer is writable for buflen >= s.len() + 1 bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(s.as_ptr(), buf as *mut u8, s.len());
        *buf.add(s.len()) = 0;
    }
    0
}

/// Prints an IA to stdout.
#[unsafe(no_mangle)]
pub extern "C" fn scion_ia_print(ia: u64) {
    c_print(&Ia(ia).to_string());
}

/// Prints a SCION address pair to stdout.
///
/// # Safety
/// `addr` must point to a valid socket address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_addr_print(addr: *const libc::sockaddr, ia: u64) {
    debug_assert!(!addr.is_null());
    let mut out = Ia(ia).to_string();
    out.push(',');
    // SAFETY: addr points to a socket address according to the contract; its family tells its size.
    let family = unsafe { (*addr).sa_family } as c_int;
    let len = match family {
        libc::AF_INET => mem::size_of::<libc::sockaddr_in>(),
        libc::AF_INET6 => mem::size_of::<libc::sockaddr_in6>(),
        _ => 0,
    };
    // SAFETY: see above.
    match unsafe { sockaddr::from_raw(addr, len as libc::socklen_t) } {
        Ok(a) => out.push_str(&format!("{}:{}", a.ip(), a.port())),
        Err(_) => out.push_str("UNKNOWN ADDR TYPE"),
    }
    c_print(&out);
}

/// Parses a SCION address of the form `<ISD-AS>,<IP>`.
///
/// # Safety
/// `str` must be a valid C string, `ia` writable, `addr` writable for `*addrlen` bytes and `addrlen` valid.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_addr_parse(
    str: *const c_char, port: u16, ia: *mut u64, addr: *mut libc::sockaddr, addrlen: *mut libc::socklen_t,
) -> c_int {
    debug_assert!(!str.is_null() && !ia.is_null() && !addr.is_null() && !addrlen.is_null());
    // SAFETY: str is a valid C string according to the contract.
    let Ok(s) = unsafe { CStr::from_ptr(str) }.to_str() else { return Error::AddrInvalid.code() };
    let (parsed_ia, sock_addr) = match addr::parse(s, port) {
        Ok(v) => v,
        Err(e) => return e.code(),
    };
    // SAFETY: addrlen is valid according to the contract.
    let capacity = unsafe { *addrlen } as usize;
    let needed = match sock_addr.ip() {
        IpAddr::V4(_) => mem::size_of::<libc::sockaddr_in>(),
        IpAddr::V6(_) => mem::size_of::<libc::sockaddr_in6>(),
    };
    if capacity < needed {
        return Error::AddrInvalid.code();
    }
    // SAFETY: the buffer is writable for `capacity >= needed` bytes, ia is writable.
    unsafe {
        sockaddr::write_raw(&sock_addr, addr, addrlen);
        *ia = parsed_ia.0;
    }
    0
}

/// Creates an IP address from a string (the wildcard address if `ip` is NULL).
///
/// # Safety
/// `ip` must be NULL or a valid C string, `addr` and `addrlen` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_addr_from_ip(
    family: c_int, ip: *const c_char, port: u16, addr: *mut libc::sockaddr_storage, addrlen: *mut libc::socklen_t,
) -> c_int {
    debug_assert!(!addr.is_null() && !addrlen.is_null());
    // SAFETY: addr is writable according to the contract.
    unsafe { std::ptr::write_bytes(addr, 0, 1) };
    let family = match AddrFamily::from_raw(family) {
        Ok(f) => f,
        Err(e) => return e.code(),
    };
    let ip = if ip.is_null() {
        None
    } else {
        // SAFETY: ip is a valid C string according to the contract.
        match unsafe { CStr::from_ptr(ip) }.to_str() {
            Ok(s) => Some(s),
            Err(_) => return Error::AddrInvalid.code(),
        }
    };
    match addr::from_ip(family, ip, port) {
        Ok(sock_addr) => {
            let (raw, len) = sockaddr::to_raw(&sock_addr);
            // SAFETY: addr and addrlen are writable according to the contract.
            unsafe {
                *addr = raw;
                *addrlen = len;
            }
            0
        }
        Err(e) => e.code(),
    }
}
