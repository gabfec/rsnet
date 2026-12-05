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

//! The C API of the SCION socket (see `scion.h`).

#![allow(improper_ctypes_definitions)]
#![allow(clippy::missing_safety_doc)]

use std::io::{IoSlice, IoSliceMut};

use libc::{c_int, c_void, msghdr, size_t, sockaddr, socklen_t, ssize_t};

use crate::control_plane::network::Network;
use crate::data_plane::path::Path;
use crate::data_plane::socket::{Dest, IOV_MAX, SCION_SO_DEBUG, Socket};
use crate::error::{Error, Result};
use crate::ia::Ia;
use crate::util::sockaddr as sa;

fn code<T>(r: Result<T>) -> c_int {
    match r {
        Ok(_) => 0,
        Err(e) => e.code(),
    }
}

fn code_isize(r: Result<usize>) -> ssize_t {
    match r {
        Ok(n) => n as ssize_t,
        Err(e) => e.code() as ssize_t,
    }
}

/// The buffers of a message, as slices. `IoSliceMut` has the layout of `iovec` on Unix, so the caller's array is used
/// as it is, without copying it. A slice cannot have a NULL pointer, which an empty buffer may have: then the entries
/// are copied into `copy`, with the empty ones as empty slices. The caller checks that there are at most IOV_MAX of
/// them.
unsafe fn iovecs<'a>(
    iov: *mut libc::iovec, iovlen: usize, copy: &'a mut Option<[IoSliceMut<'a>; IOV_MAX]>,
) -> &'a mut [IoSliceMut<'a>] {
    if iovlen == 0 {
        return &mut [];
    }
    // SAFETY: the caller guarantees that the array has iovlen entries.
    let entries = unsafe { std::slice::from_raw_parts(iov, iovlen) };
    if entries.iter().all(|v| !v.iov_base.is_null()) {
        // SAFETY: IoSliceMut is guaranteed to be ABI compatible with iovec on Unix, the pointers are not NULL, and the
        // caller guarantees that the buffers are valid and not used elsewhere while the message is received.
        return unsafe { std::slice::from_raw_parts_mut(iov as *mut IoSliceMut<'a>, iovlen) };
    }
    let out = copy.insert(std::array::from_fn(|_| IoSliceMut::new(&mut [])));
    for (slot, v) in out.iter_mut().zip(entries) {
        if v.iov_len > 0 && !v.iov_base.is_null() {
            // SAFETY: the caller guarantees that the buffers are valid.
            *slot = IoSliceMut::new(unsafe { std::slice::from_raw_parts_mut(v.iov_base as *mut u8, v.iov_len) });
        }
    }
    &mut out[..iovlen]
}

/// Like [`iovecs`], for the buffers of a message that is sent.
unsafe fn iovecs_const<'a>(
    iov: *const libc::iovec, iovlen: usize, copy: &'a mut Option<[IoSlice<'a>; IOV_MAX]>,
) -> &'a [IoSlice<'a>] {
    if iovlen == 0 {
        return &[];
    }
    // SAFETY: the caller guarantees that the array has iovlen entries.
    let entries = unsafe { std::slice::from_raw_parts(iov, iovlen) };
    if entries.iter().all(|v| !v.iov_base.is_null()) {
        // SAFETY: IoSlice is guaranteed to be ABI compatible with iovec on Unix, the pointers are not NULL, and the
        // caller guarantees that the buffers are valid.
        return unsafe { std::slice::from_raw_parts(iov as *const IoSlice<'a>, iovlen) };
    }
    let out = copy.insert([IoSlice::new(&[]); IOV_MAX]);
    for (slot, v) in out.iter_mut().zip(entries) {
        if v.iov_len > 0 && !v.iov_base.is_null() {
            // SAFETY: the caller guarantees that the buffers are valid.
            *slot = IoSlice::new(unsafe { std::slice::from_raw_parts(v.iov_base as *const u8, v.iov_len) });
        }
    }
    &out[..iovlen]
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_socket(
    scion_sock: *mut *mut Socket, addr_family: c_int, type_: c_int, protocol: c_int, network: *const Network,
) -> c_int {
    debug_assert!(!scion_sock.is_null());
    // SAFETY: a non-null network pointer comes from scion_network().
    let network = unsafe { network.as_ref() }.cloned();
    match Socket::new(addr_family, type_, protocol, network) {
        Ok(sock) => {
            // SAFETY: the caller passes a valid out pointer.
            unsafe { *scion_sock = Box::into_raw(Box::new(sock)) };
            0
        }
        Err(e) => e.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_bind(scion_sock: *mut Socket, addr: *const sockaddr, addrlen: socklen_t) -> c_int {
    debug_assert!(!scion_sock.is_null() && !addr.is_null());
    // SAFETY: the caller passes valid pointers.
    let (sock, family) = unsafe { (&mut *scion_sock, (*addr).sa_family as c_int) };
    if sock.is_bound() {
        return Error::AlreadyBound.code();
    }
    if family != libc::AF_INET && family != libc::AF_INET6 {
        return Error::AddrFamilyUnknown.code();
    }
    if family != sock.addr_family().to_raw() {
        return Error::AddrFamilyMismatch.code();
    }
    // SAFETY: the caller guarantees that addr points to addrlen bytes.
    match unsafe { sa::from_raw(addr, addrlen) } {
        Ok(addr) => code(sock.bind(addr)),
        Err(e) => e.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_connect(
    scion_sock: *mut Socket, addr: *const sockaddr, addrlen: socklen_t, ia: u64,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !addr.is_null());
    // SAFETY: the caller passes valid pointers.
    let sock = unsafe { &mut *scion_sock };
    if sock.network().is_none() {
        return Error::NetworkUnknown.code();
    }
    // SAFETY: the caller guarantees that addr points to addrlen bytes.
    match unsafe { sa::from_raw(addr, addrlen) } {
        Ok(addr) => code(sock.connect(addr, Ia(ia))),
        Err(e) => e.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_send(scion_sock: *mut Socket, buf: *const c_void, size: size_t, flags: c_int) -> ssize_t {
    // SAFETY: the caller passes a valid socket.
    if unsafe { &*scion_sock }.network().is_none() {
        return Error::NetworkUnknown.code() as ssize_t;
    }
    // SAFETY: forwarded.
    unsafe { scion_sendto(scion_sock, buf, size, flags, std::ptr::null(), 0, 0, std::ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_sendto(
    scion_sock: *mut Socket, buf: *const c_void, size: size_t, flags: c_int, dst_addr: *const sockaddr,
    addrlen: socklen_t, dst_ia: u64, path: *mut Path,
) -> ssize_t {
    debug_assert!(!scion_sock.is_null());
    debug_assert!(size == 0 || !buf.is_null());
    let mut iov = libc::iovec { iov_base: buf as *mut c_void, iov_len: size };
    // SAFETY: msghdr is plain old data, for which all zeros is a valid value.
    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = dst_addr as *mut c_void;
    msg.msg_namelen = addrlen;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    // SAFETY: msg points to valid data.
    unsafe { scion_sendmsg(scion_sock, &msg, flags, dst_ia, path) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_sendmsg(
    scion_sock: *mut Socket, msg: *const msghdr, flags: c_int, dst_ia: u64, path: *mut Path,
) -> ssize_t {
    debug_assert!(!scion_sock.is_null() && !msg.is_null());
    // SAFETY: the caller passes valid pointers.
    let (sock, msg) = unsafe { (&mut *scion_sock, &*msg) };

    if !msg.msg_control.is_null() && msg.msg_controllen > 0 {
        return Error::ControlMsgNotImplemented.code() as ssize_t;
    }

    let dst = if msg.msg_name.is_null() {
        Dest::Connected
    } else {
        // SAFETY: the caller guarantees that msg_name points to msg_namelen bytes.
        match unsafe { sa::from_raw(msg.msg_name as *const sockaddr, msg.msg_namelen) } {
            Ok(a) => Dest::Addr(a),
            Err(_) => Dest::Invalid,
        }
    };

    let iovlen = msg.msg_iovlen as usize;
    if iovlen > IOV_MAX {
        return Error::MsgTooLarge.code() as ssize_t;
    }
    let mut copy = None;
    // SAFETY: the caller guarantees that the iovecs are valid.
    let data = unsafe { iovecs_const(msg.msg_iov, iovlen, &mut copy) };
    // SAFETY: a non-null path comes from the library.
    let path = unsafe { path.as_ref() };
    code_isize(sock.send_msg_vectored(data, dst, Ia(dst_ia), path, flags))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_recv(scion_sock: *mut Socket, buf: *mut c_void, size: size_t, flags: c_int) -> ssize_t {
    // SAFETY: forwarded.
    unsafe {
        scion_recvfrom(
            scion_sock,
            buf,
            size,
            flags,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_recvfrom(
    scion_sock: *mut Socket, buf: *mut c_void, size: size_t, flags: c_int, src_addr: *mut sockaddr,
    addrlen: *mut socklen_t, src_ia: *mut u64, path: *mut Path,
) -> ssize_t {
    debug_assert!(!scion_sock.is_null() && !buf.is_null());
    let mut iov = libc::iovec { iov_base: buf, iov_len: size };
    // SAFETY: msghdr is plain old data, for which all zeros is a valid value.
    let mut msg: msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = src_addr as *mut c_void;
    if !src_addr.is_null() {
        debug_assert!(!addrlen.is_null());
        // SAFETY: addrlen is valid when src_addr is given.
        msg.msg_namelen = unsafe { *addrlen };
    }
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    // SAFETY: msg points to valid data.
    let ret = unsafe { scion_recvmsg(scion_sock, &mut msg, flags, src_ia, path) };
    if ret > 0 && !addrlen.is_null() {
        // SAFETY: addrlen is valid.
        unsafe { *addrlen = msg.msg_namelen };
    }
    ret
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_recvmsg(
    scion_sock: *mut Socket, msg: *mut msghdr, flags: c_int, src_ia: *mut u64, path: *mut Path,
) -> ssize_t {
    debug_assert!(!scion_sock.is_null() && !msg.is_null());
    // SAFETY: the caller passes valid pointers.
    let (sock, msg) = unsafe { (&mut *scion_sock, &mut *msg) };

    if let Err(e) = Socket::check_recv_flags(flags) {
        return e.code() as ssize_t;
    }
    if flags & crate::util::sys::MSG_ERRQUEUE != 0 {
        // SAFETY: msg is a valid message.
        return code_isize(unsafe { sock.recv_error_queue_raw(msg, flags) });
    }

    let iovlen = msg.msg_iovlen as usize;
    if iovlen > IOV_MAX {
        return Error::MsgTooLarge.code() as ssize_t;
    }
    let mut copy = None;
    // SAFETY: the caller guarantees that the iovecs and the control buffer are valid.
    let bufs = unsafe { iovecs(msg.msg_iov, iovlen, &mut copy) };
    let control = if msg.msg_control.is_null() {
        None
    } else {
        // SAFETY: see above.
        Some(unsafe { std::slice::from_raw_parts_mut(msg.msg_control as *mut u8, msg.msg_controllen as usize) })
    };

    // SAFETY: a non-null path comes from the library (scion_path_create).
    let path = unsafe { path.as_mut() };
    let received = match sock.recv_msg(bufs, control, flags, path) {
        Ok(r) => r,
        Err(e) => return e.code() as ssize_t,
    };

    msg.msg_flags = received.msg_flags;
    msg.msg_controllen = received.controllen as _;

    if !msg.msg_name.is_null() {
        let (raw, raw_len) = sa::to_raw(&received.src);
        if msg.msg_namelen < raw_len {
            return Error::AddrBufTooSmall.code() as ssize_t;
        }
        msg.msg_namelen = raw_len;
        // SAFETY: msg_name has room for msg_namelen (>= raw_len) bytes.
        unsafe { std::ptr::copy_nonoverlapping(&raw as *const _ as *const u8, msg.msg_name as *mut u8, raw_len as usize) };
    }

    if !src_ia.is_null() {
        // SAFETY: src_ia is a valid out pointer.
        unsafe { *src_ia = received.src_ia.0 };
    }
    received.len as ssize_t
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_close(scion_sock: *mut Socket) -> c_int {
    debug_assert!(!scion_sock.is_null());
    // SAFETY: the socket was created by scion_socket and is not used after closing.
    drop(unsafe { Box::from_raw(scion_sock) });
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_getsockopt(
    scion_sock: *const Socket, level: c_int, optname: c_int, optval: *mut c_void, optlen: *mut socklen_t,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !optval.is_null() && !optlen.is_null());
    // SAFETY: the caller passes valid pointers.
    let (sock, len) = unsafe { (&*scion_sock, &mut *optlen) };

    if level == libc::SOL_SOCKET && optname == SCION_SO_DEBUG {
        if (*len as usize) < std::mem::size_of::<bool>() {
            return Error::BufTooSmall.code();
        }
        // SAFETY: optval has room for a bool.
        unsafe { *(optval as *mut bool) = sock.debug() };
        return 0;
    }

    // SAFETY: optval points to *optlen bytes.
    let value = unsafe { std::slice::from_raw_parts_mut(optval as *mut u8, *len as usize) };
    match sock.get_opt(level, optname, value) {
        Ok(n) => {
            *len = n as socklen_t;
            0
        }
        Err(e) => e.code(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_setsockopt(
    scion_sock: *mut Socket, level: c_int, optname: c_int, optval: *const c_void, optlen: socklen_t,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !optval.is_null());
    // SAFETY: the caller passes valid pointers.
    let sock = unsafe { &mut *scion_sock };

    if level == libc::SOL_SOCKET && optname == SCION_SO_DEBUG {
        // SAFETY: optval points to a bool.
        sock.set_debug(unsafe { *(optval as *const bool) });
        return 0;
    }

    // SAFETY: optval points to optlen bytes.
    let value = unsafe { std::slice::from_raw_parts(optval as *const u8, optlen as usize) };
    code(sock.set_opt(level, optname, value))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_getsockname(
    scion_sock: *const Socket, addr: *mut sockaddr, addrlen: *mut socklen_t, ia: *mut u64,
) -> c_int {
    debug_assert!(!scion_sock.is_null());
    // SAFETY: the caller passes a valid socket.
    let sock = unsafe { &*scion_sock };

    if !sock.is_bound() {
        return Error::NotBound.code();
    }

    if !addr.is_null() {
        debug_assert!(!addrlen.is_null());
        let src = match sock.local_addr() {
            Ok(a) => a,
            Err(e) => return e.code(),
        };
        let (raw, raw_len) = sa::to_raw(&src);
        // SAFETY: addrlen is valid.
        unsafe {
            if *addrlen < raw_len {
                return Error::AddrBufTooSmall.code();
            }
            std::ptr::copy_nonoverlapping(&raw as *const _ as *const u8, addr as *mut u8, raw_len as usize);
            *addrlen = raw_len;
        }
    }

    if !ia.is_null() {
        match sock.local_ia() {
            // SAFETY: ia is a valid out pointer.
            Ok(i) => unsafe { *ia = i.0 },
            Err(e) => return e.code(),
        }
    }
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_getsockfd(scion_sock: *const Socket, fd: *mut c_int) -> c_int {
    debug_assert!(!scion_sock.is_null() && !fd.is_null());
    // SAFETY: the caller passes valid pointers.
    unsafe { *fd = (*scion_sock).as_raw_fd() };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_setsockpolicy(
    scion_sock: *mut Socket, policy: *const crate::ffi::policy::ScionPolicy,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !policy.is_null());
    // SAFETY: the caller passes valid pointers.
    let sock = unsafe { &mut *scion_sock };
    // SAFETY: policy is a valid policy.
    code(sock.set_policy(unsafe { crate::ffi::policy::adapt(policy) }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_setsockselector(
    scion_sock: *mut Socket, selector: *const crate::ffi::selector::ScionSelector,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !selector.is_null());
    // SAFETY: the caller passes valid pointers.
    let sock = unsafe { &mut *scion_sock };
    // SAFETY: selector is a valid selector.
    sock.set_selector(unsafe { crate::ffi::selector::adapt(selector) });
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_setsockerrhandler(
    scion_sock: *mut Socket, handler: *const crate::ffi::scmp::ScionScmpErrorHandler,
) -> c_int {
    debug_assert!(!scion_sock.is_null() && !handler.is_null());
    // SAFETY: the caller passes valid pointers.
    let sock = unsafe { &mut *scion_sock };
    // SAFETY: handler is a valid handler.
    sock.set_scmp_error_handler(Some(unsafe { crate::ffi::scmp::adapt_handler(handler) }));
    0
}

#[cfg(test)]
mod tests {
    use std::mem;
    use std::ptr;
    use std::sync::Arc;

    use libc::{AF_INET, AF_INET6, SOCK_DGRAM, SOL_SOCKET, sockaddr_in, sockaddr_in6};

    use super::*;
    use crate::addr::AddrFamily;
    use crate::control_plane::topology::{BorderRouter, Topology};
    use crate::data_plane::socket::test_fixture::Fixture;
    use crate::ia::Ia;

    fn network() -> Network {
        Network::new(Arc::new(Topology {
            ia: Ia::parse("1-ff00:0:110").unwrap(),
            local_core: false,
            local_addr_family: AddrFamily::Inet,
            border_routers: vec![BorderRouter { ifids: vec![1], addr: "127.0.0.1:30042".parse().unwrap() }],
            control_plane: crate::control_plane::control_service::ControlService::new("127.0.0.1:30252".parse().unwrap()),
        }))
    }

    fn loopback(port: u16) -> sockaddr_in {
        // SAFETY: sockaddr_in is plain old data.
        let mut a: sockaddr_in = unsafe { mem::zeroed() };
        a.sin_family = AF_INET as _;
        a.sin_port = port.to_be();
        a.sin_addr.s_addr = u32::from_ne_bytes([127, 0, 0, 1]);
        a
    }

    unsafe fn open(net: &Network) -> *mut Socket {
        let mut sock = ptr::null_mut();
        assert_eq!(unsafe { scion_socket(&mut sock, AF_INET, SOCK_DGRAM, 17, net) }, 0);
        sock
    }

    #[test]
    fn test_ffi_socket_creation_errors() {
        let _serial = Fixture::new();
        let net = network();
        let mut sock = ptr::null_mut();
        // SAFETY: valid pointers.
        unsafe {
            assert_eq!(
                scion_socket(&mut sock, AF_INET6, SOCK_DGRAM, 17, &net),
                Error::NetworkAddrFamilyMismatch.code()
            );
            assert_eq!(scion_socket(&mut sock, 12345, SOCK_DGRAM, 17, ptr::null()), Error::AddrFamilyUnknown.code());
        }
    }

    #[test]
    fn test_ffi_bind_getsockname_and_options() {
        let _serial = Fixture::new();
        let net = network();
        // SAFETY: valid pointers throughout.
        unsafe {
            let sock = open(&net);

            let mut addr: sockaddr_in = mem::zeroed();
            let mut len = mem::size_of::<sockaddr_in>() as socklen_t;
            assert_eq!(
                scion_getsockname(sock, &mut addr as *mut _ as *mut sockaddr, &mut len, ptr::null_mut()),
                Error::NotBound.code()
            );

            let bind_addr = loopback(0);
            assert_eq!(scion_bind(sock, &bind_addr as *const _ as *const sockaddr, mem::size_of::<sockaddr_in>() as _), 0);
            assert_eq!(
                scion_bind(sock, &bind_addr as *const _ as *const sockaddr, mem::size_of::<sockaddr_in>() as _),
                Error::AlreadyBound.code()
            );

            assert_eq!(
                scion_getsockname(sock, &mut addr as *mut _ as *mut sockaddr, &mut len, ptr::null_mut()),
                0
            );
            assert_eq!(len as usize, mem::size_of::<sockaddr_in>());
            assert_eq!(u32::from_be(addr.sin_addr.s_addr), 0x7f000001);
            assert_ne!(addr.sin_port, 0);

            let mut ia = 0u64;
            assert_eq!(scion_getsockname(sock, ptr::null_mut(), ptr::null_mut(), &mut ia), 0);
            assert_eq!(Ia(ia), Ia::parse("1-ff00:0:110").unwrap());

            len = 1;
            assert_eq!(
                scion_getsockname(sock, &mut addr as *mut _ as *mut sockaddr, &mut len, ptr::null_mut()),
                Error::AddrBufTooSmall.code()
            );

            // The debug option is handled by the library itself.
            let mut debug = true;
            let mut optlen = mem::size_of::<bool>() as socklen_t;
            assert_eq!(
                scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &mut debug as *mut _ as *mut c_void, &mut optlen),
                0
            );
            assert!(!debug);
            debug = true;
            assert_eq!(
                scion_setsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &debug as *const _ as *const c_void, 1),
                0
            );
            debug = false;
            assert_eq!(
                scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &mut debug as *mut _ as *mut c_void, &mut optlen),
                0
            );
            assert!(debug);
            optlen = 0;
            assert_eq!(
                scion_getsockopt(sock, SOL_SOCKET, SCION_SO_DEBUG, &mut debug as *mut _ as *mut c_void, &mut optlen),
                Error::BufTooSmall.code()
            );

            let mut fd = -1;
            assert_eq!(scion_getsockfd(sock, &mut fd), 0);
            assert!(fd >= 0);

            assert_eq!(scion_close(sock), 0);
        }
    }

    #[test]
    fn test_ffi_bind_errors() {
        let _serial = Fixture::new();
        let net = network();
        // SAFETY: valid pointers throughout.
        unsafe {
            let sock = open(&net);
            let addr6: sockaddr_in6 = {
                let mut a: sockaddr_in6 = mem::zeroed();
                a.sin6_family = AF_INET6 as _;
                a.sin6_addr.s6_addr = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
                a
            };
            assert_eq!(
                scion_bind(sock, &addr6 as *const _ as *const sockaddr, mem::size_of::<sockaddr_in6>() as _),
                Error::AddrFamilyMismatch.code()
            );
            let mut unknown: sockaddr = mem::zeroed();
            unknown.sa_family = libc::AF_UNIX as _;
            assert_eq!(
                scion_bind(sock, &unknown, mem::size_of::<sockaddr>() as _),
                Error::AddrFamilyUnknown.code()
            );
            scion_close(sock);
        }
    }

    #[test]
    fn test_ffi_send_control_message() {
        let _serial = Fixture::new();
        let net = network();
        // SAFETY: valid pointers throughout.
        unsafe {
            let sock = open(&net);
            let bind_addr = loopback(0);
            assert_eq!(scion_bind(sock, &bind_addr as *const _ as *const sockaddr, mem::size_of::<sockaddr_in>() as _), 0);

            // The control messages of the underlying socket have no meaning for a SCION socket.
            #[repr(align(8))]
            struct Control([u8; 32]);
            let mut control = Control([0; 32]);
            let mut data = *b"x";
            let mut iov = libc::iovec { iov_base: data.as_mut_ptr() as *mut c_void, iov_len: 1 };
            let dst = loopback(30000);
            let mut msg: msghdr = mem::zeroed();
            msg.msg_name = &dst as *const _ as *mut c_void;
            msg.msg_namelen = mem::size_of::<sockaddr_in>() as _;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.0.as_mut_ptr() as *mut c_void;
            msg.msg_controllen = 24;
            assert_eq!(
                scion_sendmsg(sock, &msg, 0, 0, ptr::null_mut()),
                Error::ControlMsgNotImplemented.code() as ssize_t
            );
            scion_close(sock);
        }
    }

    #[test]
    fn test_ffi_udp_round_trip_with_small_address_buffer() {
        let _serial = Fixture::new();
        let net = network();
        // SAFETY: valid pointers throughout.
        unsafe {
            let sender = open(&net);
            let receiver = open(&net);
            let bind_addr = loopback(0);
            for s in [sender, receiver] {
                assert_eq!(scion_bind(s, &bind_addr as *const _ as *const sockaddr, mem::size_of::<sockaddr_in>() as _), 0);
            }
            let mut receiver_addr: sockaddr_in = mem::zeroed();
            let mut len = mem::size_of::<sockaddr_in>() as socklen_t;
            assert_eq!(scion_getsockname(receiver, &mut receiver_addr as *mut _ as *mut sockaddr, &mut len, ptr::null_mut()), 0);
            let ia = net.topology.ia.0;

            let timeout = libc::timeval { tv_sec: 1, tv_usec: 0 };
            assert_eq!(
                scion_setsockopt(receiver, SOL_SOCKET, libc::SO_RCVTIMEO, &timeout as *const _ as *const c_void, mem::size_of::<libc::timeval>() as _),
                0
            );

            assert_eq!(
                scion_sendto(sender, b"hello".as_ptr() as *const c_void, 5, 0, &receiver_addr as *const _ as *const sockaddr, len, ia, ptr::null_mut()),
                5
            );

            let mut buf = [0u8; 16];
            let mut from: sockaddr_in = mem::zeroed();
            let mut from_len = 1 as socklen_t;
            assert_eq!(
                scion_recvfrom(receiver, buf.as_mut_ptr() as *mut c_void, buf.len(), 0, &mut from as *mut _ as *mut sockaddr, &mut from_len, ptr::null_mut(), ptr::null_mut()),
                Error::AddrBufTooSmall.code() as ssize_t
            );

            assert_eq!(
                scion_sendto(sender, b"hello".as_ptr() as *const c_void, 5, 0, &receiver_addr as *const _ as *const sockaddr, len, ia, ptr::null_mut()),
                5
            );
            let mut from_ia = 0u64;
            let mut path: *mut Path = ptr::null_mut();
            assert_eq!(crate::ffi::path::scion_path_create(&mut path), 0);
            from_len = mem::size_of::<sockaddr_in>() as socklen_t;
            assert_eq!(
                scion_recvfrom(receiver, buf.as_mut_ptr() as *mut c_void, buf.len(), 0, &mut from as *mut _ as *mut sockaddr, &mut from_len, &mut from_ia, path),
                5
            );
            assert_eq!(&buf[..5], b"hello");
            assert_eq!(from_ia, ia);
            assert_eq!(from_len as usize, mem::size_of::<sockaddr_in>());
            assert_eq!((*path).path_type, crate::data_plane::path::PathType::Empty);
            drop(Box::from_raw(path));

            scion_close(sender);
            scion_close(receiver);
        }
    }

    #[test]
    fn test_ffi_msg_with_several_buffers() {
        let _serial = Fixture::new();
        let net = network();
        // SAFETY: valid pointers throughout.
        unsafe {
            let sender = open(&net);
            let receiver = open(&net);
            let bind_addr = loopback(0);
            for s in [sender, receiver] {
                assert_eq!(scion_bind(s, &bind_addr as *const _ as *const sockaddr, mem::size_of::<sockaddr_in>() as _), 0);
            }
            let mut dst: sockaddr_in = mem::zeroed();
            let mut len = mem::size_of::<sockaddr_in>() as socklen_t;
            assert_eq!(scion_getsockname(receiver, &mut dst as *mut _ as *mut sockaddr, &mut len, ptr::null_mut()), 0);
            let ia = net.topology.ia.0;
            let timeout = libc::timeval { tv_sec: 1, tv_usec: 0 };
            assert_eq!(
                scion_setsockopt(receiver, SOL_SOCKET, libc::SO_RCVTIMEO, &timeout as *const _ as *const c_void, mem::size_of::<libc::timeval>() as _),
                0
            );

            // Buffers that are used as they are (no NULL pointer) and buffers that are copied (an empty one with a NULL
            // pointer), for sending and for receiving
            let empty = libc::iovec { iov_base: ptr::null_mut(), iov_len: 0 };
            let (mut a, mut b) = (*b"hel", *b"lo!");
            for send_empty in [false, true] {
                for recv_empty in [false, true] {
                    let iov_a = libc::iovec { iov_base: a.as_mut_ptr() as *mut c_void, iov_len: a.len() };
                    let iov_b = libc::iovec { iov_base: b.as_mut_ptr() as *mut c_void, iov_len: b.len() };
                    let mut send_iov = if send_empty { vec![iov_a, empty, iov_b] } else { vec![iov_a, iov_b] };
                    let mut msg: msghdr = mem::zeroed();
                    msg.msg_name = &dst as *const _ as *mut c_void;
                    msg.msg_namelen = len;
                    msg.msg_iov = send_iov.as_mut_ptr();
                    msg.msg_iovlen = send_iov.len() as _;
                    assert_eq!(scion_sendmsg(sender, &msg, 0, ia, ptr::null_mut()), 6);

                    let (mut x, mut y) = ([0u8; 4], [0u8; 4]);
                    let iov_x = libc::iovec { iov_base: x.as_mut_ptr() as *mut c_void, iov_len: x.len() };
                    let iov_y = libc::iovec { iov_base: y.as_mut_ptr() as *mut c_void, iov_len: y.len() };
                    let mut recv_iov = if recv_empty { vec![empty, iov_x, iov_y] } else { vec![iov_x, iov_y] };
                    let mut msg: msghdr = mem::zeroed();
                    msg.msg_iov = recv_iov.as_mut_ptr();
                    msg.msg_iovlen = recv_iov.len() as _;
                    assert_eq!(scion_recvmsg(receiver, &mut msg, 0, ptr::null_mut(), ptr::null_mut()), 6);
                    assert_eq!(&x, b"hell");
                    assert_eq!(&y[..2], b"o!");
                    // The iovecs of the caller are not changed
                    assert_eq!(recv_iov.last().unwrap().iov_len, 4);
                }
            }

            scion_close(sender);
            scion_close(receiver);
        }
    }
}
