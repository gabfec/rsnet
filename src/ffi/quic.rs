// Copyright 2026 ETH Zurich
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

//! C API: `scion/scion_quic.h` (feature `quic`).

use std::ffi::{CStr, c_char, c_int, c_void};

use libc::{size_t, sockaddr, socklen_t, ssize_t};

use crate::control_plane::network::Network;
use crate::error::Error;
use crate::ia::Ia;
use crate::quic::{Config, Connection};
use crate::util::sockaddr as sa;

/// `struct scion_quic_config`
#[repr(C)]
pub struct ScionQuicConfig {
    pub alpn: *const c_char,
    pub server_name: *const c_char,
    pub ca_pem: *const c_char,
    pub ca_pem_len: size_t,
    pub local_addr: *const sockaddr,
    pub local_addrlen: socklen_t,
    pub policy: *const crate::ffi::policy::ScionPolicy,
    pub debug: bool,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_connect(
    conn: *mut *mut Connection, network: *mut Network, addr: *const sockaddr, addrlen: socklen_t, ia: u64,
    config: *const ScionQuicConfig,
) -> c_int {
    if conn.is_null()
        || network.is_null()
        || addr.is_null()
        || addrlen as usize > std::mem::size_of::<libc::sockaddr_storage>()
        || config.is_null()
        // SAFETY: config is not NULL.
        || unsafe { (*config).alpn }.is_null()
    {
        return Error::Generic.code();
    }
    // SAFETY: the caller passes valid pointers.
    let (network, config) = unsafe { (&*network, &*config) };
    // SAFETY: the caller guarantees that addr points to addrlen bytes.
    let addr = match unsafe { sa::from_raw(addr, addrlen) } {
        Ok(a) => a,
        Err(_) => return Error::Generic.code(),
    };
    // SAFETY: the strings and buffers of the configuration are valid.
    let rust_config = unsafe {
        let local_addr = if config.local_addr.is_null() {
            None
        } else {
            match sa::from_raw(config.local_addr, config.local_addrlen) {
                Ok(a) => Some(a),
                Err(e) => return e.code(),
            }
        };
        Config {
            alpn: CStr::from_ptr(config.alpn).to_bytes(),
            server_name: if config.server_name.is_null() {
                None
            } else {
                match CStr::from_ptr(config.server_name).to_str() {
                    Ok(s) => Some(s),
                    Err(_) => return Error::TlsSetupFail.code(),
                }
            },
            ca_pem: (!config.ca_pem.is_null())
                .then(|| std::slice::from_raw_parts(config.ca_pem as *const u8, config.ca_pem_len)),
            local_addr,
            policy: (!config.policy.is_null()).then(|| crate::ffi::policy::adapt(config.policy)),
            debug: config.debug,
        }
    };
    match Connection::connect(network, addr, Ia(ia), rust_config) {
        Ok(c) => {
            // SAFETY: conn is a valid out pointer.
            unsafe { *conn = Box::into_raw(Box::new(c)) };
            0
        }
        Err(e) => e.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_getfd(conn: *const Connection, fd: *mut c_int) -> c_int {
    // SAFETY: the caller passes valid pointers.
    unsafe { *fd = (*conn).as_raw_fd() };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_timeout(conn: *const Connection) -> c_int {
    // SAFETY: the connection is valid; computing the timeout only updates the timers of quinn.
    unsafe { &mut *(conn as *mut Connection) }.timeout_ms().unwrap_or(-1)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_process(conn: *mut Connection) -> c_int {
    // SAFETY: the caller passes a valid connection.
    crate::error::to_code(unsafe { &mut *conn }.process())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_wait(conn: *mut Connection, timeout_ms: c_int) -> c_int {
    // SAFETY: the caller passes a valid connection.
    crate::error::to_code(unsafe { &mut *conn }.wait(timeout_ms))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_is_established(conn: *const Connection) -> bool {
    // SAFETY: the caller passes a valid connection.
    unsafe { &*conn }.is_established()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_write(conn: *mut Connection, buf: *const c_void, len: size_t) -> ssize_t {
    let data = if len == 0 { &[][..] } else {
        // SAFETY: the caller guarantees that buf has len bytes.
        unsafe { std::slice::from_raw_parts(buf as *const u8, len) }
    };
    // SAFETY: the caller passes a valid connection.
    match unsafe { &mut *conn }.write(data) {
        Ok(n) => n as ssize_t,
        Err(e) => e.code() as ssize_t,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_shutdown(conn: *mut Connection) -> c_int {
    // SAFETY: the caller passes a valid connection.
    crate::error::to_code(unsafe { &mut *conn }.shutdown())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_read(conn: *mut Connection, buf: *mut c_void, len: size_t) -> ssize_t {
    let data = if len == 0 { &mut [][..] } else {
        // SAFETY: the caller guarantees that buf has room for len bytes.
        unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, len) }
    };
    // SAFETY: the caller passes a valid connection.
    match unsafe { &mut *conn }.read(data) {
        Ok(n) => n as ssize_t,
        Err(e) => e.code() as ssize_t,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_quic_close(conn: *mut Connection) {
    if !conn.is_null() {
        // SAFETY: the connection was created by scion_quic_connect.
        unsafe { Box::from_raw(conn) }.close();
    }
}
