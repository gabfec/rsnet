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

//! C API of the topology (`scion_topology.h`).

use std::ffi::{CStr, c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::sync::Arc;

use crate::control_plane::endhost_api;
use crate::control_plane::topology::Topology;
use crate::error::{Error, to_code};
use crate::ia::Ia;

/// Borrows the topology behind a C `struct scion_topology *` as an `Arc` (the reference count is increased).
///
/// # Safety
/// `topology` must be a pointer returned by `scion_topology_from_file` or `scion_topology_from_endhost_api` that was
/// not freed.
pub(crate) unsafe fn arc_from_raw(topology: *const Topology) -> Arc<Topology> {
    // SAFETY: guaranteed by the caller; the strong count is incremented for the new Arc.
    unsafe {
        Arc::increment_strong_count(topology);
        Arc::from_raw(topology)
    }
}

/// Initializes a topology from a file.
///
/// # Safety
/// `topology` must be writable and `path` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_topology_from_file(topology: *mut *mut Topology, path: *const c_char) -> c_int {
    debug_assert!(!topology.is_null());
    if path.is_null() {
        return Error::FileNotFound.code();
    }
    // SAFETY: path is a valid C string according to the contract.
    let path = unsafe { CStr::from_ptr(path) };
    let Ok(path) = path.to_str() else { return Error::FileNotFound.code() };
    match Topology::from_file(path) {
        Ok(topo) => {
            // SAFETY: topology is writable according to the contract.
            unsafe { *topology = Arc::into_raw(Arc::new(topo)) as *mut Topology };
            0
        }
        Err(e) => to_code(Err(e)),
    }
}

/// Initializes a topology with the endhost API of the local AS, which tells the topology the routers of the AS.
///
/// # Safety
/// `topology` must be writable and `url` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_topology_from_endhost_api(
    topology: *mut *mut Topology, url: *const c_char, ia: u64,
) -> c_int {
    // SAFETY: guaranteed by the caller; a NULL CA file is the CA certificates of the system.
    unsafe { scion_topology_from_endhost_api_with_ca(topology, url, ia, std::ptr::null()) }
}

/// Initializes a topology with the endhost API of the local AS, like `scion_topology_from_endhost_api()`, but verifies
/// the certificate of an https endhost API with the CA certificates of a PEM file instead of those of the system.
///
/// # Safety
/// `topology` must be writable, `url` a valid C string and `ca_file` NULL or a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_topology_from_endhost_api_with_ca(
    topology: *mut *mut Topology, url: *const c_char, ia: u64, ca_file: *const c_char,
) -> c_int {
    debug_assert!(!topology.is_null());
    debug_assert!(!url.is_null());
    if url.is_null() {
        return Error::AddrInvalid.code();
    }
    // SAFETY: url is a valid C string according to the contract.
    let url = unsafe { CStr::from_ptr(url) };
    // SAFETY: ca_file is NULL or a valid C string according to the contract.
    let ca_file = (!ca_file.is_null()).then(|| unsafe { CStr::from_ptr(ca_file) });
    let ca_file = ca_file.map(|file| std::path::Path::new(std::ffi::OsStr::from_bytes(file.to_bytes())));
    match endhost_api::from_endhost_api(url.to_bytes(), Ia(ia), ca_file) {
        Ok(topo) => {
            // SAFETY: topology is writable according to the contract.
            unsafe { *topology = Arc::into_raw(Arc::new(topo)) as *mut Topology };
            0
        }
        Err(e) => to_code(Err(e)),
    }
}

/// Gets the IA from the topology.
///
/// # Safety
/// `topo` must be a valid topology.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_topology_get_local_ia(topo: *const Topology) -> u64 {
    debug_assert!(!topo.is_null());
    // SAFETY: topo is valid according to the contract.
    let ia: Ia = unsafe { &*topo }.local_ia();
    ia.0
}

/// Frees a topology.
///
/// # Safety
/// `topo` must be NULL or a topology that was not freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_topology_free(topo: *mut Topology) {
    if !topo.is_null() {
        // SAFETY: the pointer came from Arc::into_raw.
        drop(unsafe { Arc::from_raw(topo as *const Topology) });
    }
}
