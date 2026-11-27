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

//! C API of path selection policies (`scion_policy.h`).

use std::ffi::c_void;
use std::ptr;

use crate::common::path_collection::PathCollection;
use crate::control_plane::policy::{HighestBandwidth, HighestMtu, LeastHops, LowestLatency, MinMtu, PathPolicy};

pub type ScionPolicyFn = Option<unsafe extern "C" fn(*mut PathCollection, *mut c_void)>;

/// `struct scion_policy`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScionPolicy {
    pub r#fn: ScionPolicyFn,
    pub ctx: *mut c_void,
}

// SAFETY: the statics below have a NULL context.
unsafe impl Sync for ScionPolicy {}

unsafe extern "C" fn sort_least_hops(paths: *mut PathCollection, _ctx: *mut c_void) {
    // SAFETY: the caller passes a valid collection.
    LeastHops.apply(unsafe { &mut *paths });
}

unsafe extern "C" fn sort_highest_mtu(paths: *mut PathCollection, _ctx: *mut c_void) {
    // SAFETY: the caller passes a valid collection.
    HighestMtu.apply(unsafe { &mut *paths });
}

unsafe extern "C" fn sort_lowest_latency(paths: *mut PathCollection, _ctx: *mut c_void) {
    // SAFETY: the caller passes a valid collection.
    LowestLatency.apply(unsafe { &mut *paths });
}

unsafe extern "C" fn sort_highest_bandwidth(paths: *mut PathCollection, _ctx: *mut c_void) {
    // SAFETY: the caller passes a valid collection.
    HighestBandwidth.apply(unsafe { &mut *paths });
}

unsafe extern "C" fn filter_min_mtu(paths: *mut PathCollection, ctx: *mut c_void) {
    // The MTU is read when the policy is applied, like csnet does.
    // SAFETY: the context is the pointer given to scion_policy_min_mtu, which the caller keeps alive.
    let mtu = unsafe { *(ctx as *const u32) };
    // SAFETY: the caller passes a valid collection.
    MinMtu(mtu).apply(unsafe { &mut *paths });
}

/// Prefers paths with few hops.
#[unsafe(no_mangle)]
pub static scion_policy_least_hops: ScionPolicy = ScionPolicy { r#fn: Some(sort_least_hops), ctx: ptr::null_mut() };

/// Prefers paths with a high MTU.
#[unsafe(no_mangle)]
pub static scion_policy_highest_mtu: ScionPolicy = ScionPolicy { r#fn: Some(sort_highest_mtu), ctx: ptr::null_mut() };

/// Prefers paths with a low latency.
#[unsafe(no_mangle)]
pub static scion_policy_lowest_latency: ScionPolicy =
    ScionPolicy { r#fn: Some(sort_lowest_latency), ctx: ptr::null_mut() };

/// Prefers paths with a high bandwidth.
#[unsafe(no_mangle)]
pub static scion_policy_highest_bandwidth: ScionPolicy =
    ScionPolicy { r#fn: Some(sort_highest_bandwidth), ctx: ptr::null_mut() };

/// Creates a policy that removes the paths with an MTU smaller than `*mtu`. The pointer must stay valid for as long
/// as the policy is used.
#[unsafe(no_mangle)]
pub extern "C" fn scion_policy_min_mtu(mtu: *mut u32) -> ScionPolicy {
    ScionPolicy { r#fn: Some(filter_min_mtu), ctx: mtu as *mut c_void }
}

struct CPolicy {
    r#fn: ScionPolicyFn,
    ctx: *mut c_void,
}

// SAFETY: like in csnet, the user of the C API is responsible for the thread safety of the context.
unsafe impl Send for CPolicy {}

impl PathPolicy for CPolicy {
    fn apply(&mut self, paths: &mut PathCollection) {
        if let Some(f) = self.r#fn {
            // SAFETY: the callback gets the live collection, as in C.
            unsafe { f(paths as *mut PathCollection, self.ctx) };
        }
    }
}

/// Wraps a C policy (copying the struct, like the C socket does) so that it can be used as a [`PathPolicy`].
///
/// # Safety
/// `policy` must point to a valid `struct scion_policy`.
pub unsafe fn adapt(policy: *const ScionPolicy) -> Box<dyn PathPolicy> {
    // SAFETY: guaranteed by the caller.
    let policy = unsafe { *policy };
    Box::new(CPolicy { r#fn: policy.r#fn, ctx: policy.ctx })
}
