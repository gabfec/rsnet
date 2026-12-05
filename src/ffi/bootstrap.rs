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

//! C API: bootstrapping (`scion_topology.h`).

use std::ffi::{CStr, c_char, c_int};

use crate::control_plane::control_service::bootstrapper;
use crate::error::{Error, to_code};

/// Tries to automatically bootstrap the topology and store it.
///
/// # Safety
/// `topology_path` must be a valid C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_bootstrap(topology_path: *const c_char) -> c_int {
    if topology_path.is_null() {
        return Error::FileNotFound.code();
    }
    // SAFETY: topology_path is a valid C string according to the contract.
    let path = unsafe { CStr::from_ptr(topology_path) };
    let Ok(path) = path.to_str() else { return Error::FileNotFound.code() };
    to_code(bootstrapper::bootstrap(path))
}
