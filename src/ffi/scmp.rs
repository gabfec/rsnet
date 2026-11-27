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

//! The C API of `scion_scmp.h`.

use std::ffi::{c_char, c_void};
use std::ptr;

use crate::data_plane::scmp::{
    self, SCMP_ECHO_HDR_LEN, ScmpEcho, ScmpError, ScmpErrorHandler, ScmpErrorInfo, ScmpTraceroute, ScmpType,
};
use crate::error::{self, Error};
use crate::ia::Ia;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PacketTooBig {
    pub mtu: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ParameterProblem {
    pub pointer: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExternalInterfaceDown {
    pub ia: u64,
    pub interface: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct InternalConnectivityDown {
    pub ia: u64,
    pub ingress_interface: u64,
    pub egress_interface: u64,
}

/// The type specific information of `struct scion_scmp_error`.
#[repr(C)]
#[derive(Clone, Copy)]
pub union ScionScmpErrorInfo {
    pub packet_too_big: PacketTooBig,
    pub parameter_problem: ParameterProblem,
    pub external_interface_down: ExternalInterfaceDown,
    pub internal_connectivity_down: InternalConnectivityDown,
}

/// `struct scion_scmp_error`
#[repr(C)]
pub struct ScionScmpError {
    /// `enum scion_scmp_type`
    pub type_: u32,
    pub code: u8,
    pub info: ScionScmpErrorInfo,
    pub packet: *const u8,
    pub packet_length: u16,
}

/// `struct scion_scmp_echo`
#[repr(C)]
pub struct ScionScmpEcho {
    pub type_: u32,
    pub id: u16,
    pub seqno: u16,
    pub data: *const u8,
    pub data_length: u16,
}

/// `struct scion_scmp_traceroute`
#[repr(C)]
pub struct ScionScmpTraceroute {
    pub type_: u32,
    pub id: u16,
    pub seqno: u16,
    pub ia: u64,
    pub interface: u64,
}

pub type ScionScmpErrorHandlerFn = unsafe extern "C" fn(scmp_error: *const ScionScmpError, ctx: *mut c_void);

/// `struct scion_scmp_error_handler`
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScionScmpErrorHandler {
    pub r#fn: Option<ScionScmpErrorHandlerFn>,
    pub ctx: *mut c_void,
}

// SAFETY: the user guarantees that the context can be used by the thread that calls the handler.
unsafe impl Send for ScionScmpErrorHandler {}

unsafe fn slice<'a>(buf: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        // SAFETY: guaranteed by the caller.
        unsafe { std::slice::from_raw_parts(buf, len) }
    }
}

unsafe fn slice_mut<'a>(buf: *mut u8, len: usize) -> &'a mut [u8] {
    if len == 0 {
        &mut []
    } else {
        // SAFETY: guaranteed by the caller.
        unsafe { std::slice::from_raw_parts_mut(buf, len) }
    }
}

/// Converts the C error message to the Rust one.
///
/// # Safety
/// `e` must point to a valid `struct scion_scmp_error`.
pub unsafe fn error_from_c(e: &ScionScmpError) -> ScmpError<'_> {
    let kind = ScmpType(e.type_ as u8);
    // SAFETY: the union is plain old data; which member is meaningful depends on the type.
    let info = unsafe {
        match ScmpType(e.type_ as u8) {
            ScmpType::PACKET_TOO_BIG => ScmpErrorInfo::PacketTooBig { mtu: e.info.packet_too_big.mtu },
            ScmpType::PARAMETER_PROBLEM => {
                ScmpErrorInfo::ParameterProblem { pointer: e.info.parameter_problem.pointer }
            }
            ScmpType::EXTERNAL_INTERFACE_DOWN => ScmpErrorInfo::ExternalInterfaceDown {
                ia: Ia(e.info.external_interface_down.ia),
                interface: e.info.external_interface_down.interface,
            },
            ScmpType::INTERNAL_CONNECTIVITY_DOWN => ScmpErrorInfo::InternalConnectivityDown {
                ia: Ia(e.info.internal_connectivity_down.ia),
                ingress_interface: e.info.internal_connectivity_down.ingress_interface,
                egress_interface: e.info.internal_connectivity_down.egress_interface,
            },
            _ => ScmpErrorInfo::None,
        }
    };
    // SAFETY: the packet has packet_length readable bytes (or is NULL with length 0).
    let packet = unsafe { slice(e.packet, usize::from(e.packet_length)) };
    ScmpError { kind: if e.type_ > 255 { ScmpType(0) } else { kind }, code: e.code, info, packet }
}

/// Converts the Rust error message to the C one. The `packet` member points into `e` and is not owned.
pub fn error_to_c_borrowed(e: &ScmpError<'_>) -> ScionScmpError {
    let mut info = ScionScmpErrorInfo { external_interface_down: ExternalInterfaceDown { ia: 0, interface: 0 } };
    // Zero the whole union first, then set the member that is used.
    info.internal_connectivity_down = InternalConnectivityDown { ia: 0, ingress_interface: 0, egress_interface: 0 };
    match e.info {
        ScmpErrorInfo::None => {}
        ScmpErrorInfo::PacketTooBig { mtu } => info.packet_too_big = PacketTooBig { mtu },
        ScmpErrorInfo::ParameterProblem { pointer } => info.parameter_problem = ParameterProblem { pointer },
        ScmpErrorInfo::ExternalInterfaceDown { ia, interface } => {
            info.external_interface_down = ExternalInterfaceDown { ia: ia.0, interface }
        }
        ScmpErrorInfo::InternalConnectivityDown { ia, ingress_interface, egress_interface } => {
            info.internal_connectivity_down =
                InternalConnectivityDown { ia: ia.0, ingress_interface, egress_interface }
        }
    }
    ScionScmpError {
        type_: u32::from(e.kind.0),
        code: e.code,
        info,
        packet: if e.packet.is_empty() { ptr::null() } else { e.packet.as_ptr() },
        packet_length: e.packet.len() as u16,
    }
}

/// Adapts a C SCMP error handler to the Rust handler. A NULL handler or function yields a handler that does nothing.
///
/// # Safety
/// `handler` must be NULL or point to a valid handler, whose function and context stay valid for as long as the
/// returned handler is used.
pub unsafe fn adapt_handler(handler: *const ScionScmpErrorHandler) -> ScmpErrorHandler {
    if handler.is_null() {
        return Box::new(|_| {});
    }
    // SAFETY: the handler is valid.
    let handler = unsafe { *handler };
    let Some(func) = handler.r#fn else {
        return Box::new(|_| {});
    };
    Box::new(move |error: &ScmpError<'_>| {
        let c_error = error_to_c_borrowed(error);
        // Capture the whole handler (and not only its context pointer), which is Send.
        let handler = &handler;
        // SAFETY: the function is provided by the user, who guarantees that it can be called with the context.
        unsafe { func(&c_error, handler.ctx) };
    })
}

// Internal in csnet: not part of the public C API, so not exported.
pub unsafe extern "C" fn scion_scmp_get_type(buf: *const u8, buf_len: u16) -> u32 {
    // SAFETY: the caller guarantees that buf has buf_len bytes.
    u32::from(scmp::get_type(unsafe { slice(buf, usize::from(buf_len)) }).0)
}

// Internal in csnet: not part of the public C API, so not exported.
pub unsafe extern "C" fn scion_scmp_get_code(buf: *const u8, buf_len: u16) -> u8 {
    // SAFETY: the caller guarantees that buf has buf_len bytes.
    scmp::get_code(unsafe { slice(buf, usize::from(buf_len)) })
}

// Internal in csnet: not part of the public C API, so not exported.
pub unsafe extern "C" fn scion_scmp_is_error(buf: *const u8, buf_len: u16) -> bool {
    // SAFETY: the caller guarantees that buf has buf_len bytes.
    scmp::is_error(unsafe { slice(buf, usize::from(buf_len)) })
}

fn type_from_c(t: u32) -> ScmpType {
    // A value that does not fit into a byte is not a type the specification defines.
    if t > 255 { ScmpType(255) } else { ScmpType(t as u8) }
}

// Internal in csnet: not part of the public C API, so not exported.
pub extern "C" fn scion_scmp_type_str(type_: u32) -> *const c_char {
    type_from_c(type_).name_cstr().as_ptr()
}

// Internal in csnet: not part of the public C API, so not exported.
pub extern "C" fn scion_scmp_code_str(type_: u32, code: u8) -> *const c_char {
    type_from_c(type_).code_cstr(code).as_ptr()
}

// ---- echo ----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_scmp_echo_len(scmp_echo: *const ScionScmpEcho) -> u16 {
    // SAFETY: the caller guarantees a valid pointer.
    (SCMP_ECHO_HDR_LEN as u16).wrapping_add(unsafe { (*scmp_echo).data_length })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_scmp_echo_serialize(
    scmp_echo: *const ScionScmpEcho,
    buf: *mut u8,
    buf_len: u16,
) -> i32 {
    // SAFETY: the caller guarantees valid pointers and lengths.
    let (echo, buf) = unsafe {
        let e = &*scmp_echo;
        (
            ScmpEcho {
                kind: ScmpType(e.type_ as u8),
                id: e.id,
                seqno: e.seqno,
                data: slice(e.data, usize::from(e.data_length)),
            },
            slice_mut(buf, usize::from(buf_len)),
        )
    };
    error::to_code(echo.serialize(buf))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_scmp_echo_deserialize(
    buf: *const u8,
    buf_len: u16,
    scmp_echo: *mut ScionScmpEcho,
) -> i32 {
    // SAFETY: the caller guarantees valid pointers and lengths.
    let result = ScmpEcho::deserialize(unsafe { slice(buf, usize::from(buf_len)) });
    let echo = match result {
        Ok(e) => e,
        Err(e) => return e.code(),
    };
    // The data is not copied, it points into the buffer
    let data = if echo.data.is_empty() { ptr::null() } else { echo.data.as_ptr() };
    // SAFETY: the caller guarantees a valid output pointer.
    unsafe {
        *scmp_echo = ScionScmpEcho {
            type_: u32::from(echo.kind.0),
            id: echo.id,
            seqno: echo.seqno,
            data,
            data_length: echo.data.len() as u16,
        };
    }
    0
}

// ---- traceroute ----

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_scmp_traceroute_serialize(
    scmp_traceroute: *const ScionScmpTraceroute,
    buf: *mut u8,
    buf_len: usize,
) -> i32 {
    // SAFETY: the caller guarantees valid pointers and lengths.
    let (t, buf) = unsafe {
        let t = &*scmp_traceroute;
        (
            ScmpTraceroute {
                kind: ScmpType(t.type_ as u8),
                id: t.id,
                seqno: t.seqno,
                ia: Ia(t.ia),
                interface: t.interface,
            },
            slice_mut(buf, buf_len),
        )
    };
    error::to_code(t.serialize(buf))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_scmp_traceroute_deserialize(
    buf: *const u8,
    buf_len: usize,
    scmp_traceroute: *mut ScionScmpTraceroute,
) -> i32 {
    // SAFETY: the caller guarantees valid pointers and lengths.
    match ScmpTraceroute::deserialize(unsafe { slice(buf, buf_len) }) {
        Ok(t) => {
            // SAFETY: the caller guarantees a valid output pointer.
            unsafe {
                *scmp_traceroute = ScionScmpTraceroute {
                    type_: u32::from(t.kind.0),
                    id: t.id,
                    seqno: t.seqno,
                    ia: t.ia.0,
                    interface: t.interface,
                };
            }
            0
        }
        Err(e) => e.code(),
    }
}

// ---- errors ----

// Internal in csnet: not part of the public C API, so not exported.
pub unsafe extern "C" fn scion_scmp_error_len(scmp_error: *const ScionScmpError) -> usize {
    // SAFETY: the caller guarantees a valid pointer.
    unsafe { error_from_c(&*scmp_error) }.len()
}

// Internal in csnet: not part of the public C API, so not exported.
pub unsafe extern "C" fn scion_scmp_error_serialize(
    scmp_error: *const ScionScmpError,
    buf: *mut u8,
    buf_len: usize,
) -> i32 {
    // SAFETY: the caller guarantees valid pointers and lengths.
    let (error, buf) = unsafe { (error_from_c(&*scmp_error), slice_mut(buf, buf_len)) };
    error::to_code(error.serialize(buf))
}

// Internal in csnet: not part of the public C API, so not exported.
pub unsafe extern "C" fn scion_scmp_error_deserialize(
    buf: *const u8,
    buf_len: usize,
    scmp_error: *mut ScionScmpError,
) -> i32 {
    // SAFETY: the caller guarantees valid pointers and lengths.
    let error = match ScmpError::deserialize(unsafe { slice(buf, buf_len) }) {
        Ok(e) => e,
        Err(e) => return e.code(),
    };
    // The quoted packet is not copied, it points into the buffer
    let c_error = error_to_c_borrowed(&error);
    // SAFETY: the caller guarantees a valid output pointer.
    unsafe { *scmp_error = c_error };
    0
}

/// Copies a string into a C buffer like `snprintf` does: truncated and always terminated if the buffer is not empty.
/// Returns 0 if everything fit, SCION_ERR_BUF_TOO_SMALL otherwise.
unsafe fn write_str(s: &str, buf: *mut c_char, buf_len: usize) -> i32 {
    if buf_len > 0 {
        let n = s.len().min(buf_len - 1);
        // SAFETY: buf has buf_len bytes and n + 1 <= buf_len.
        unsafe {
            ptr::copy_nonoverlapping(s.as_ptr(), buf as *mut u8, n);
            *buf.add(n) = 0;
        }
    }
    if s.len() < buf_len { 0 } else { Error::BufTooSmall.code() }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_scmp_error_str(
    scmp_error: *const ScionScmpError,
    buf: *mut c_char,
    buf_len: usize,
) -> i32 {
    // SAFETY: the caller guarantees valid pointers and lengths.
    unsafe { write_str(&error_from_c(&*scmp_error).to_string(), buf, buf_len) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_scmp_error_print(scmp_error: *const ScionScmpError) {
    let mut buf = [0 as c_char; scmp::SCMP_ERROR_STRLEN];
    // SAFETY: the caller guarantees a valid pointer; buf has the length that is passed.
    if unsafe { scion_scmp_error_str(scmp_error, buf.as_mut_ptr(), buf.len()) } == 0 {
        // SAFETY: the string was written terminated.
        let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
        println!("{}", s.to_string_lossy());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn packet_too_big(mtu: u16) -> ScionScmpError {
        let mut e = error_to_c_borrowed(&ScmpError {
            kind: ScmpType::PACKET_TOO_BIG,
            code: 0,
            info: ScmpErrorInfo::PacketTooBig { mtu },
            packet: &[],
        });
        e.packet = ptr::null_mut();
        e
    }

    #[test]
    fn layout_matches_header() {
        assert_eq!(std::mem::size_of::<ScionScmpErrorInfo>(), 24);
        assert_eq!(std::mem::offset_of!(ScionScmpError, info), 8);
        assert_eq!(std::mem::offset_of!(ScionScmpError, packet), 32);
        assert_eq!(std::mem::size_of::<ScionScmpError>(), 48);
        assert_eq!(std::mem::size_of::<ScionScmpEcho>(), 24);
        assert_eq!(std::mem::size_of::<ScionScmpTraceroute>(), 24);
        assert_eq!(std::mem::size_of::<ScionScmpErrorHandler>(), 16);
    }

    // The quoted packet is at the end of the message, it is not copied
    #[test]
    fn test_scmp_error_deserialize_does_not_copy() {
        let bytes = [0x01, 0x04, 0, 0, 0, 0, 0, 0, 0xaa, 0xbb, 0xcc];
        let mut error = std::mem::MaybeUninit::<ScionScmpError>::uninit();
        unsafe {
            assert_eq!(scion_scmp_error_deserialize(bytes.as_ptr(), bytes.len(), error.as_mut_ptr()), 0);
            let error = error.assume_init();
            assert_eq!(error.packet, bytes[8..].as_ptr());
            assert_eq!(error.packet_length, 3);
        }
    }

    #[test]
    fn test_scmp_error_str_buffer_too_small() {
        let error = packet_too_big(1280);
        let expected = "SCMP error: packet too big, MTU 1280";
        let mut buf = [0x7f as c_char; 64];
        unsafe {
            // The string fits exactly into a buffer that has room for the terminating zero.
            assert_eq!(scion_scmp_error_str(&error, buf.as_mut_ptr(), expected.len() + 1), 0);
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_str().unwrap(), expected);

            // Otherwise it is cut off, but still terminated.
            assert_eq!(scion_scmp_error_str(&error, buf.as_mut_ptr(), expected.len()), -4);
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_str().unwrap(), "SCMP error: packet too big, MTU 128");
            assert_eq!(scion_scmp_error_str(&error, buf.as_mut_ptr(), 1), -4);
            assert_eq!(CStr::from_ptr(buf.as_ptr()).to_str().unwrap(), "");
            assert_eq!(scion_scmp_error_str(&error, ptr::null_mut(), 0), -4);
        }
    }

    #[test]
    fn c_functions_round_trip() {
        unsafe {
            let error = packet_too_big(1400);
            assert_eq!(scion_scmp_error_len(&error), 8);
            let mut buf = [0u8; 8];
            assert_eq!(scion_scmp_error_serialize(&error, buf.as_mut_ptr(), 8), 0);
            assert_eq!(buf, [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x78]);
            assert_eq!(scion_scmp_error_serialize(&error, buf.as_mut_ptr(), 7), -4);

            assert_eq!(scion_scmp_get_type(buf.as_ptr(), 8), 2);
            assert!(scion_scmp_is_error(buf.as_ptr(), 8));
            assert_eq!(CStr::from_ptr(scion_scmp_type_str(130)).to_str().unwrap(), "traceroute request");
            assert_eq!(CStr::from_ptr(scion_scmp_code_str(1, 4)).to_str().unwrap(), "port unreachable");
            assert_eq!(CStr::from_ptr(scion_scmp_type_str(1000)).to_str().unwrap(), "unknown");

            // echo
            let data = [1u8, 2, 3];
            let echo = ScionScmpEcho { type_: 128, id: 1, seqno: 2, data: data.as_ptr(), data_length: 3 };
            assert_eq!(scion_scmp_echo_len(&echo), 11);
            let mut ebuf = [0u8; 11];
            assert_eq!(scion_scmp_echo_serialize(&echo, ebuf.as_mut_ptr(), 11), 0);
            let mut out = std::mem::MaybeUninit::<ScionScmpEcho>::uninit();
            assert_eq!(scion_scmp_echo_deserialize(ebuf.as_ptr(), 11, out.as_mut_ptr()), 0);
            let out = out.assume_init();
            assert_eq!(std::slice::from_raw_parts(out.data, 3), &data);
            // The data is not copied
            assert_eq!(out.data, ebuf[8..].as_ptr());
        }
    }

    #[test]
    fn handler_adapter_calls_c_function() {
        unsafe extern "C" fn handler(e: *const ScionScmpError, ctx: *mut c_void) {
            let seen = unsafe { &mut *(ctx as *mut Vec<(u32, u16)>) };
            let e = unsafe { &*e };
            seen.push((e.type_, unsafe { e.info.packet_too_big.mtu }));
        }
        let mut seen: Vec<(u32, u16)> = Vec::new();
        let h = ScionScmpErrorHandler { r#fn: Some(handler), ctx: &mut seen as *mut _ as *mut c_void };
        let mut adapted = unsafe { adapt_handler(&h) };
        adapted(&ScmpError {
            kind: ScmpType::PACKET_TOO_BIG,
            code: 0,
            info: ScmpErrorInfo::PacketTooBig { mtu: 1280 },
            packet: &[1, 2],
        });
        assert_eq!(seen, vec![(2, 1280)]);
    }
}
