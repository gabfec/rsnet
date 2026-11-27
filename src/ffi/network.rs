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

//! C API: `struct scion_network`.

use std::ffi::{CStr, c_char, c_int};

use crate::control_plane::network::Network;
use crate::control_plane::topology::Topology;

/// Initializes a network with a topology.
///
/// # Safety
/// `net` must be writable and `topology` a valid topology.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_network(net: *mut *mut Network, topology: *const Topology) -> c_int {
    debug_assert!(!net.is_null() && !topology.is_null());
    // SAFETY: topology is valid according to the contract.
    let topology = unsafe { super::topology::arc_from_raw(topology) };
    // SAFETY: net is writable according to the contract.
    unsafe { *net = Box::into_raw(Box::new(Network::new(topology))) };
    0
}

/// Frees a network.
///
/// # Safety
/// `net` must be NULL or a network that was not freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_network_free(net: *mut Network) {
    if !net.is_null() {
        // SAFETY: the pointer came from Box::into_raw.
        drop(unsafe { Box::from_raw(net) });
    }
}

/// Loads the TRCs of a directory into a network, see [`Network::load_trcs`].
///
/// # Safety
/// `net` must be a valid network and `dir` a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_network_load_trcs(net: *mut Network, dir: *const c_char) -> c_int {
    debug_assert!(!net.is_null() && !dir.is_null());
    // SAFETY: dir is a valid C string according to the contract.
    let Ok(dir) = unsafe { CStr::from_ptr(dir) }.to_str() else {
        return crate::error::Error::FileNotFound.code();
    };
    // SAFETY: net is valid according to the contract.
    crate::error::to_code(unsafe { &*net }.load_trcs(dir))
}

/// Gets the local address family of a network (`enum scion_addr_family`).
///
/// # Safety
/// `net` must be a valid network.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_network_get_local_addr_family(net: *const Network) -> c_int {
    debug_assert!(!net.is_null());
    // SAFETY: net is valid according to the contract.
    unsafe { &*net }.local_addr_family().to_raw()
}
