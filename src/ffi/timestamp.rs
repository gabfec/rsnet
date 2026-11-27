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

//! The C API of the timestamps (see `scion_timestamp.h`).

#![allow(improper_ctypes_definitions)]

use std::ffi::{CStr, c_char};

use libc::{c_int, msghdr, timespec};

use crate::data_plane::socket::Socket;
use crate::data_plane::timestamp::{self, Timestamp, TimestampLevel};
use crate::error::to_code;

/// `struct scion_timestamp`
#[repr(C)]
pub struct ScionTimestamp {
    pub level: c_int,
    pub time: timespec,
}

fn fill(out: &mut ScionTimestamp, t: Timestamp) {
    out.level = t.level as c_int;
    out.time = timespec { tv_sec: t.time.as_secs() as _, tv_nsec: t.time.subsec_nanos() as _ };
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_timestamp_set_level(scion_sock: *mut Socket, level: c_int) -> c_int {
    debug_assert!(!scion_sock.is_null());
    let level = match level {
        0 => TimestampLevel::User,
        1 => TimestampLevel::Kernel,
        // Every higher level asks for the best the platform provides.
        _ => TimestampLevel::Hardware,
    };
    // SAFETY: the caller passes a valid socket.
    to_code(unsafe { &mut *scion_sock }.set_timestamp_level(level))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_timestamp_get_rx(
    scion_sock: *mut Socket, msg: *const msghdr, timestamp: *mut ScionTimestamp,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !msg.is_null() && !timestamp.is_null());
    // SAFETY: the caller passes valid pointers.
    let (sock, msg) = unsafe { (&*scion_sock, &*msg) };
    let control: &[u8] = if msg.msg_control.is_null() {
        &[]
    } else {
        // SAFETY: the control buffer holds msg_controllen bytes.
        unsafe { std::slice::from_raw_parts(msg.msg_control as *const u8, msg.msg_controllen as usize) }
    };
    match sock.get_rx_timestamp(control) {
        Ok(t) => {
            // SAFETY: timestamp is a valid out pointer.
            fill(unsafe { &mut *timestamp }, t);
            0
        }
        Err(e) => e.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_timestamp_get_tx(
    scion_sock: *mut Socket, timestamp: *mut ScionTimestamp, timeout_ms: c_int,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !timestamp.is_null());
    // SAFETY: the caller passes a valid socket.
    match unsafe { &mut *scion_sock }.get_tx_timestamp(timeout_ms) {
        Ok(t) => {
            // SAFETY: timestamp is a valid out pointer.
            fill(unsafe { &mut *timestamp }, t);
            0
        }
        Err(e) => e.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_set_hwtimestamping(ifname: *const c_char, enable: bool) -> c_int {
    debug_assert!(!ifname.is_null());
    // SAFETY: ifname is a null-terminated string.
    match unsafe { CStr::from_ptr(ifname) }.to_str() {
        Ok(name) => to_code(timestamp::set_hwtimestamping(name, enable)),
        Err(_) => crate::error::Error::AddrNotAvailable.code(),
    }
}
