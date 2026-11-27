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

//! The C API of `scion_selector.h`.

use std::ffi::c_void;

use crate::common::path_collection::PathCollection;
use crate::data_plane::path::Path;
use crate::data_plane::selector::{DefaultSelector, PathSelector};

/// `scion_selector_fn`: chooses a path of a collection. `current` is the path that is currently in use, or NULL.
pub type ScionSelectorFn =
    unsafe extern "C" fn(paths: *mut PathCollection, current: *const Path, ctx: *mut c_void) -> *mut Path;

/// `struct scion_selector`
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScionSelector {
    pub r#fn: Option<ScionSelectorFn>,
    pub ctx: *mut c_void,
}

// SAFETY: only the default selector is shared as a static, which has no context.
unsafe impl Sync for ScionSelector {}
unsafe impl Send for ScionSelector {}

unsafe extern "C" fn default_select(
    paths: *mut PathCollection,
    current: *const Path,
    _ctx: *mut c_void,
) -> *mut Path {
    // SAFETY: the caller passes a live collection.
    let paths = unsafe { &mut *paths };
    let current_index = paths.position(|p| std::ptr::eq(p, current));
    match DefaultSelector.select(paths, current_index) {
        Some(i) => paths.get_mut(i).map_or(std::ptr::null_mut(), |p| p as *mut Path),
        None => std::ptr::null_mut(),
    }
}

/// The selector that keeps using the current path for as long as possible (see `DefaultSelector`).
#[unsafe(no_mangle)]
pub static scion_selector_default: ScionSelector =
    ScionSelector { r#fn: Some(default_select), ctx: std::ptr::null_mut() };

struct CSelector(ScionSelector);

// SAFETY: the user guarantees that the selector can be called by the thread that uses the socket.
unsafe impl Send for CSelector {}

impl PathSelector for CSelector {
    fn select(&mut self, paths: &PathCollection, current: Option<usize>) -> Option<usize> {
        let func = self.0.r#fn?;
        let current_ptr = current.and_then(|i| paths.get(i)).map_or(std::ptr::null(), |p| p as *const Path);
        // The C function receives pointers to the live collection and its paths and may use the collection
        // functions on them. The collection is only borrowed immutably here, but the C API hands out a mutable
        // pointer, so a selector that modifies the collection relies on the caller not using it concurrently.
        let collection = paths as *const PathCollection as *mut PathCollection;
        // SAFETY: the user guarantees that the function can be called with its context.
        let chosen = unsafe { func(collection, current_ptr, self.0.ctx) };
        if chosen.is_null() {
            return None;
        }
        paths.position(|p| std::ptr::eq(p, chosen as *const Path))
    }
}

/// Adapts a C selector to the Rust trait. The returned path pointer is mapped back to an index of the collection
/// without copying any path. A NULL selector (or function) yields the default selector.
///
/// # Safety
/// `selector` must be NULL or point to a valid selector, whose function and context stay valid for as long as the
/// returned selector is used.
pub unsafe fn adapt(selector: *const ScionSelector) -> Box<dyn PathSelector> {
    if selector.is_null() {
        return Box::new(DefaultSelector);
    }
    // SAFETY: the selector is valid.
    let selector = unsafe { *selector };
    if selector.r#fn.is_none() {
        return Box::new(DefaultSelector);
    }
    Box::new(CSelector(selector))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::path_metadata::{PathInterface, PathMetadata};
    use crate::data_plane::path::PathType;
    use crate::ia::Ia;

    fn collection() -> PathCollection {
        let paths = (1..=3)
            .map(|via| {
                let mut p = Path::new(Ia(1), Ia(3), PathType::Scion, Vec::new());
                p.metadata = Some(PathMetadata {
                    interfaces: vec![PathInterface { id: via, ia: Ia(1) }, PathInterface { id: 1, ia: Ia(via + 10) }],
                    ..Default::default()
                });
                p
            })
            .collect();
        PathCollection::from_paths(paths)
    }

    #[test]
    fn default_selector_through_c_pointers() {
        let mut paths = collection();
        let first = paths.get(0).unwrap() as *const Path;
        let second = paths.get(1).unwrap() as *const Path;
        let func = scion_selector_default.r#fn.unwrap();
        unsafe {
            assert_eq!(func(&mut paths, std::ptr::null(), scion_selector_default.ctx) as *const Path, first);
            assert_eq!(func(&mut paths, second, scion_selector_default.ctx) as *const Path, second);
            let mut empty = PathCollection::new();
            assert!(func(&mut empty, std::ptr::null(), std::ptr::null_mut()).is_null());
        }
    }

    #[test]
    fn adapter_maps_pointers_to_indices() {
        // A C selector that always picks the last path.
        unsafe extern "C" fn last(paths: *mut PathCollection, _c: *const Path, _ctx: *mut c_void) -> *mut Path {
            let paths = unsafe { &mut *paths };
            let n = paths.len();
            paths.get_mut(n - 1).map_or(std::ptr::null_mut(), |p| p as *mut Path)
        }
        let sel = ScionSelector { r#fn: Some(last), ctx: std::ptr::null_mut() };
        let mut adapted = unsafe { adapt(&sel) };
        let paths = collection();
        assert_eq!(adapted.select(&paths, Some(0)), Some(2));

        let mut default = unsafe { adapt(&scion_selector_default) };
        assert_eq!(default.select(&paths, Some(1)), Some(1));
        assert_eq!(default.select(&PathCollection::new(), None), None);
    }
}
