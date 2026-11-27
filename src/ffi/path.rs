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

//! C API of paths, path metadata and path collections (`scion_path.h`).
//!
//! A `struct scion_path *` is a pointer to a [`Path`] and a `struct scion_path_collection *` a pointer to a
//! [`PathCollection`], both created with `Box::into_raw`.

use std::ffi::{CString, c_char, c_int, c_uint, c_void};
use std::ptr;

use crate::common::path_collection::PathCollection;
use crate::control_plane::network::Network;
use crate::control_plane::path_fetch;
use crate::control_plane::path_metadata::{LinkType, PathMetadata};
use crate::data_plane::path::{Path, PathType};
use crate::error;
use crate::ia::Ia;

/// Prints a string with C's `printf`, so that the output is ordered with the output of C code that uses stdio.
pub(crate) fn c_print(s: &str) {
    let bytes: Vec<u8> = s.bytes().filter(|b| *b != 0).collect();
    // SAFETY: the format string is a literal and the argument a valid NUL terminated string.
    unsafe {
        let c = CString::from_vec_unchecked(bytes);
        libc::printf(c"%s".as_ptr(), c.as_ptr());
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScionPathInterface {
    pub id: u64,
    pub ia: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScionGeoCoordinates {
    pub latitude: f32,
    pub longitude: f32,
    pub address: *mut c_char,
}

/// `struct scion_path_metadata`.
#[repr(C)]
pub struct ScionPathMetadata {
    pub ases: *mut u64,
    pub ases_len: usize,
    pub interfaces: *mut ScionPathInterface,
    pub interfaces_len: usize,
    pub mtu: u32,
    pub expiry: i64,
    pub latencies: *mut libc::timeval,
    pub bandwidths: *mut u64,
    pub geo: *mut ScionGeoCoordinates,
    pub link_types: *mut u32,
    pub internal_hops: *mut u32,
    pub notes: *mut *mut c_char,
}

pub type ScionPathPredicateFn = Option<unsafe extern "C" fn(*mut Path, *mut c_void) -> bool>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScionPathPredicate {
    pub r#fn: ScionPathPredicateFn,
    pub ctx: *mut c_void,
}

pub type ScionPathComparatorFn = Option<unsafe extern "C" fn(*mut Path, *mut Path, *mut c_void) -> c_int>;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ScionPathComparator {
    pub r#fn: ScionPathComparatorFn,
    pub ctx: *mut c_void,
    pub ascending: bool,
}

/// The C view of the metadata of a path. Owns the arrays the C struct points to.
struct CMetadata {
    raw: ScionPathMetadata,
    _ases: Vec<u64>,
    _interfaces: Vec<ScionPathInterface>,
    _latencies: Vec<libc::timeval>,
    _bandwidths: Vec<u64>,
    _geo: Vec<ScionGeoCoordinates>,
    _strings: Vec<CString>,
    _link_types: Vec<u32>,
    _internal_hops: Vec<u32>,
    _notes: Vec<*mut c_char>,
}

// SAFETY: the raw pointers point into the vectors of the struct itself, which are not shared.
unsafe impl Send for CMetadata {}

fn vec_ptr<T>(v: &mut Vec<T>) -> *mut T {
    if v.is_empty() { ptr::null_mut() } else { v.as_mut_ptr() }
}

fn c_string(s: &str) -> CString {
    CString::new(s.bytes().filter(|b| *b != 0).collect::<Vec<u8>>()).unwrap_or_default()
}

impl CMetadata {
    fn new(meta: &PathMetadata) -> CMetadata {
        let mut ases: Vec<u64> = meta.ases.iter().map(|ia| ia.0).collect();
        let mut interfaces: Vec<ScionPathInterface> =
            meta.interfaces.iter().map(|i| ScionPathInterface { id: i.id, ia: i.ia.0 }).collect();
        // An unset latency is 0 s and -1 us.
        let mut latencies: Vec<libc::timeval> = meta
            .latencies
            .iter()
            .map(|l| match l {
                Some(d) => libc::timeval { tv_sec: d.as_secs() as libc::time_t, tv_usec: d.subsec_micros() as libc::suseconds_t },
                None => libc::timeval { tv_sec: 0, tv_usec: -1 },
            })
            .collect();
        let mut bandwidths: Vec<u64> = meta.bandwidths.iter().map(|b| b.unwrap_or(0)).collect();
        let mut strings: Vec<CString> = Vec::new();
        let mut geo: Vec<ScionGeoCoordinates> = Vec::with_capacity(meta.geo.len());
        for g in &meta.geo {
            geo.push(match g {
                None => ScionGeoCoordinates { latitude: f32::NAN, longitude: f32::NAN, address: ptr::null_mut() },
                Some(g) => {
                    let address = match &g.address {
                        Some(a) => {
                            strings.push(c_string(a));
                            strings.last().unwrap().as_ptr() as *mut c_char
                        }
                        None => ptr::null_mut(),
                    };
                    ScionGeoCoordinates { latitude: g.latitude, longitude: g.longitude, address }
                }
            });
        }
        let mut link_types: Vec<u32> = meta.link_types.iter().map(|l: &LinkType| *l as u32).collect();
        let mut internal_hops: Vec<u32> = meta.internal_hops.iter().map(|h| h.unwrap_or(0)).collect();
        let note_strings: Vec<CString> = meta.notes.iter().map(|n| c_string(n)).collect();
        let mut notes: Vec<*mut c_char> = note_strings.iter().map(|n| n.as_ptr() as *mut c_char).collect();
        strings.extend(note_strings);

        let raw = ScionPathMetadata {
            ases: vec_ptr(&mut ases),
            ases_len: meta.ases.len(),
            interfaces: vec_ptr(&mut interfaces),
            interfaces_len: meta.interfaces.len(),
            mtu: meta.mtu,
            expiry: meta.expiry,
            latencies: vec_ptr(&mut latencies),
            bandwidths: vec_ptr(&mut bandwidths),
            geo: vec_ptr(&mut geo),
            link_types: vec_ptr(&mut link_types),
            internal_hops: vec_ptr(&mut internal_hops),
            notes: vec_ptr(&mut notes),
        };
        CMetadata {
            raw,
            _ases: ases,
            _interfaces: interfaces,
            _latencies: latencies,
            _bandwidths: bandwidths,
            _geo: geo,
            _strings: strings,
            _link_types: link_types,
            _internal_hops: internal_hops,
            _notes: notes,
        }
    }
}

// SCION path

/// Reverses a path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_create(path: *mut *mut Path) -> c_int {
    debug_assert!(!path.is_null());
    // The buffer fits the longest SCION path, so receiving a packet on the path does not allocate memory
    // SAFETY: the caller passes a valid out pointer.
    unsafe { *path = Box::into_raw(Box::new(Path::for_receiving())) };
    0
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_reverse(path: *mut Path) -> c_int {
    // SAFETY: the caller passes a valid path.
    let path = unsafe { &mut *path };
    error::to_code(path.reverse())
}

/// Gets the number of hops of a path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_get_numhops(path: *const Path) -> usize {
    // SAFETY: the caller passes a valid path.
    unsafe { &*path }.num_hops()
}

/// Checks if a path is down.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_is_down(path: *const Path) -> bool {
    // SAFETY: the caller passes a valid path.
    unsafe { &*path }.is_down()
}

/// Makes the border router of one interface of a path process the SCMP message sent along the path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_set_router_alert(path: *mut Path, interface_index: usize) -> c_int {
    // SAFETY: the caller passes a valid path.
    let path = unsafe { &mut *path };
    error::to_code(path.set_router_alert(interface_index))
}

/// Frees a path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_free(path: *mut Path) {
    if !path.is_null() {
        // SAFETY: paths handed out by the library are created with Box::into_raw.
        drop(unsafe { Box::from_raw(path) });
    }
}

/// Gets the metadata of a path. The metadata is owned by the path. NULL if the path has no metadata.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_get_metadata(path: *const Path) -> *const ScionPathMetadata {
    // SAFETY: the caller passes a valid path.
    let path = unsafe { &*path };
    let Some(meta) = &path.metadata else { return ptr::null() };
    let cache = path.ffi_cache.0.get_or_init(|| Box::new(CMetadata::new(meta)));
    match cache.downcast_ref::<CMetadata>() {
        Some(c) => &c.raw,
        None => ptr::null(),
    }
}

fn interfaces_text(meta: &PathMetadata) -> String {
    let interfaces = &meta.interfaces;
    if interfaces.is_empty() {
        return String::new();
    }
    // Print first AS
    let mut out = format!("{} {}>", interfaces[0].ia, interfaces[0].id);
    // Print Intermediate ASes
    for i in 0..interfaces.len().saturating_sub(2) / 2 {
        let in_intf = &interfaces[i * 2 + 1];
        let out_intf = &interfaces[i * 2 + 2];
        out.push_str(&format!("{} {} {}>", in_intf.id, in_intf.ia, out_intf.id));
    }
    // Print last AS
    let last = &interfaces[interfaces.len() - 1];
    out.push_str(&format!("{} {}", last.id, last.ia));
    out
}

/// The text `scion_path_print` prints.
pub fn path_text(path: &Path) -> String {
    match (path.path_type, &path.metadata) {
        (PathType::Empty, _) => "Hops: Empty Path\n".to_string(),
        (PathType::Scion, Some(meta)) => format!("Hops: [{}] MTU: {}\n", interfaces_text(meta), meta.mtu),
        (PathType::Scion, None) => String::new(),
    }
}

/// Prints a path to stdout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_print(path: *const Path) {
    if path.is_null() {
        return;
    }
    // SAFETY: checked for NULL above.
    c_print(&path_text(unsafe { &*path }));
}

/// Prints the metadata of a path to stdout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_print_metadata(path: *const Path) {
    // SAFETY: the caller passes a valid path.
    match &unsafe { &*path }.metadata {
        Some(meta) => c_print(&meta.to_text()),
        None => c_print("No metadata available\n"),
    }
}

// SCION path collection

/// Frees a path collection and all the paths in it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_free(paths: *mut PathCollection) {
    if !paths.is_null() {
        // SAFETY: collections handed out by the library are created with Box::into_raw.
        drop(unsafe { Box::from_raw(paths) });
    }
}

/// Finds the first path of a collection for which the predicate is true. NULL if there is none.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_find(
    paths: *mut PathCollection,
    predicate: ScionPathPredicate,
) -> *mut Path {
    // SAFETY: the caller passes a valid collection.
    let paths = unsafe { &mut *paths };
    let Some(f) = predicate.r#fn else { return ptr::null_mut() };
    for p in paths.as_ptrs() {
        // SAFETY: the pointers point to the live paths of the collection.
        if unsafe { f(p, predicate.ctx) } {
            return p;
        }
    }
    ptr::null_mut()
}

/// Gets and removes the first path of a collection. The path must be freed by the caller.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_pop(paths: *mut PathCollection) -> *mut Path {
    // SAFETY: the caller passes a valid collection.
    let paths = unsafe { &mut *paths };
    match paths.remove(0) {
        Some(path) => Box::into_raw(path),
        None => ptr::null_mut(),
    }
}

/// Gets the first path of a collection without removing it. NULL if the collection is empty.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_first(paths: *mut PathCollection) -> *mut Path {
    // SAFETY: the caller passes a valid collection.
    let paths = unsafe { &mut *paths };
    match paths.get_mut(0) {
        Some(path) => path as *mut Path,
        None => ptr::null_mut(),
    }
}

/// Sorts a collection.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_sort(paths: *mut PathCollection, comparator: ScionPathComparator) {
    // SAFETY: the caller passes a valid collection.
    let paths = unsafe { &mut *paths };
    let Some(f) = comparator.r#fn else { return };
    paths.sort_by(comparator.ascending, |a, b| {
        // SAFETY: the pointers point to live paths of the collection, which the callback must not free.
        let ret = unsafe { f(a as *const Path as *mut Path, b as *const Path as *mut Path, comparator.ctx) };
        ret.cmp(&0)
    });
}

/// Removes the paths for which the predicate is false from a collection and frees them.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_filter(paths: *mut PathCollection, predicate: ScionPathPredicate) {
    // SAFETY: the caller passes a valid collection.
    let paths = unsafe { &mut *paths };
    let Some(f) = predicate.r#fn else { return };
    paths.retain(|p| {
        // SAFETY: the pointer points to a live path of the collection.
        unsafe { f(p as *const Path as *mut Path, predicate.ctx) }
    });
}

/// Gets the number of paths in a collection.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_size(paths: *const PathCollection) -> usize {
    // SAFETY: the caller passes a valid collection.
    unsafe { &*paths }.len()
}

/// Creates an array of the paths of a collection. The array must be freed (with `free`) by the caller, the paths
/// must not be.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_as_array(
    paths: *mut PathCollection,
    len: *mut usize,
) -> *mut *mut Path {
    // SAFETY: the caller passes a valid collection and length pointer.
    let (paths, len) = unsafe { (&mut *paths, &mut *len) };
    let ptrs = paths.as_ptrs();
    // SAFETY: calloc returns memory for the array (at least one element so that the result is never NULL).
    let array = unsafe { libc::calloc(ptrs.len().max(1), std::mem::size_of::<*mut Path>()) } as *mut *mut Path;
    if array.is_null() {
        *len = 0;
        return array;
    }
    for (i, p) in ptrs.iter().enumerate() {
        // SAFETY: i is within the allocated array.
        unsafe { *array.add(i) = *p };
    }
    *len = ptrs.len();
    array
}

/// The text `scion_path_collection_print` prints.
pub fn collection_text(paths: &PathCollection) -> String {
    if paths.is_empty() {
        return String::new();
    }
    let mut out = String::from("Available paths:\n");
    let mut length = 0;
    for (i, path) in paths.iter().enumerate() {
        if path.path_type == PathType::Empty {
            if i == 0 {
                out.push_str("0 Hops:\n");
            }
        } else {
            if path.metadata.as_ref().is_none_or(|m| m.interfaces.is_empty()) {
                out.push_str(&format!(
                    "[{}]: Path priniting unavailable due to missing metadata.                     (IMPORTANT: deserialized paths can never be printed as the metadata is never present)\n",
                    i
                ));
                continue;
            }
            let current_length = path.num_hops();
            if current_length > length {
                length = current_length;
                out.push_str(&format!("{} Hops:\n", length));
            }
        }
        out.push_str(&format!("[{}]:  ", i));
        out.push_str(&path_text(path));
    }
    out
}

/// Prints a path collection to stdout.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_print(paths: *const PathCollection) {
    if paths.is_null() {
        return;
    }
    // SAFETY: checked for NULL above.
    c_print(&collection_text(unsafe { &*paths }));
}

/// Fetches the paths from the local SCION network to the destination IA.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn scion_path_collection_fetch(
    network: *const Network,
    dst: u64,
    opt: c_uint,
    paths: *mut *mut PathCollection,
) -> c_int {
    // SAFETY: the caller passes a valid network.
    let network = unsafe { &*network };
    match path_fetch::fetch(network, Ia(dst), opt) {
        Ok(collection) => {
            // SAFETY: the caller passes a valid output pointer.
            unsafe { *paths = Box::into_raw(Box::new(collection)) };
            0
        }
        Err(e) => e.code(),
    }
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};
    use std::time::Duration;

    use super::*;
    use crate::control_plane::path_metadata::{GeoCoordinates, PathInterface};
    use crate::ffi::policy::{ScionPolicy, scion_policy_highest_mtu, scion_policy_least_hops, scion_policy_min_mtu};

    // The sizes and offsets of the C structs of scion_path.h and scion_policy.h on a 64 bit platform.
    #[test]
    #[cfg(target_pointer_width = "64")]
    fn struct_layouts_match_the_header() {
        assert_eq!(size_of::<ScionPathMetadata>(), 96);
        assert_eq!(offset_of!(ScionPathMetadata, ases_len), 8);
        assert_eq!(offset_of!(ScionPathMetadata, interfaces), 16);
        assert_eq!(offset_of!(ScionPathMetadata, interfaces_len), 24);
        assert_eq!(offset_of!(ScionPathMetadata, mtu), 32);
        assert_eq!(offset_of!(ScionPathMetadata, expiry), 40);
        assert_eq!(offset_of!(ScionPathMetadata, latencies), 48);
        assert_eq!(offset_of!(ScionPathMetadata, bandwidths), 56);
        assert_eq!(offset_of!(ScionPathMetadata, geo), 64);
        assert_eq!(offset_of!(ScionPathMetadata, link_types), 72);
        assert_eq!(offset_of!(ScionPathMetadata, internal_hops), 80);
        assert_eq!(offset_of!(ScionPathMetadata, notes), 88);
        assert_eq!(size_of::<ScionGeoCoordinates>(), 16);
        assert_eq!(size_of::<ScionPathInterface>(), 16);
        assert_eq!(size_of::<ScionPathComparator>(), 24);
        assert_eq!(offset_of!(ScionPathComparator, ascending), 16);
        assert_eq!(size_of::<ScionPathPredicate>(), 16);
        assert_eq!(size_of::<ScionPolicy>(), 16);
    }

    fn make_path(id: u32, interfaces: usize, mtu: u32) -> Path {
        let mut path = Path::new(Ia(1), Ia(2), PathType::Scion, Vec::new());
        path.weight = id;
        path.metadata = Some(PathMetadata {
            ases: vec![Ia(1), Ia(2)],
            interfaces: (0..interfaces)
                .map(|i| PathInterface { id: i as u64 + 1, ia: Ia(if i < interfaces / 2 { 1 } else { 2 }) })
                .collect(),
            mtu,
            expiry: 1700000000,
            ..Default::default()
        });
        path
    }

    fn into_raw(c: PathCollection) -> *mut PathCollection {
        Box::into_raw(Box::new(c))
    }

    unsafe extern "C" fn mtu_at_least(path: *mut Path, ctx: *mut c_void) -> bool {
        unsafe { (*path).metadata.as_ref().unwrap().mtu >= *(ctx as *const u32) }
    }

    unsafe extern "C" fn by_weight(a: *mut Path, b: *mut Path, _ctx: *mut c_void) -> c_int {
        unsafe { (*a).weight as c_int - (*b).weight as c_int }
    }

    #[test]
    fn metadata_c_view() {
        let mut path = make_path(1, 2, 1400);
        {
            let meta = path.metadata.as_mut().unwrap();
            meta.latencies = vec![Some(Duration::from_micros(2_500_001))];
            meta.bandwidths = vec![None];
            meta.geo = vec![
                Some(GeoCoordinates { latitude: 1.5, longitude: 2.5, address: Some("Zurich".into()) }),
                None,
            ];
            meta.link_types = vec![LinkType::OpenNet];
            meta.notes = vec!["a note".into(), String::new()];
        }
        let c = unsafe { &*scion_path_get_metadata(&path) };
        unsafe {
            assert_eq!(c.mtu, 1400);
            assert_eq!(c.expiry, 1700000000);
            assert_eq!(c.interfaces_len, 2);
            assert_eq!((*c.interfaces.add(1)).id, 2);
            assert_eq!(c.ases_len, 2);
            assert_eq!(*c.ases.add(1), 2);
            let l = *c.latencies;
            assert_eq!((l.tv_sec, l.tv_usec), (2, 500001));
            assert_eq!(*c.bandwidths, 0);
            assert_eq!(std::ffi::CStr::from_ptr((*c.geo).address).to_str().unwrap(), "Zurich");
            assert!((*c.geo.add(1)).latitude.is_nan() && (*c.geo.add(1)).address.is_null());
            assert_eq!(*c.link_types, 3);
            assert!(c.internal_hops.is_null());
            assert_eq!(std::ffi::CStr::from_ptr(*c.notes).to_str().unwrap(), "a note");
            assert_eq!(std::ffi::CStr::from_ptr(*c.notes.add(1)).to_bytes().len(), 0);
            // The same pointer is returned on every call.
            assert_eq!(scion_path_get_metadata(&path), c as *const ScionPathMetadata);
        }
        path.metadata = None;
        path.ffi_cache = Default::default();
        assert!(unsafe { scion_path_get_metadata(&path) }.is_null());
    }

    #[test]
    fn collection_functions() {
        let mut c = PathCollection::new();
        c.push(make_path(3, 2, 1500));
        c.push(make_path(1, 4, 1280));
        c.push(make_path(2, 2, 1400));
        let paths = into_raw(c);

        unsafe {
            assert_eq!(scion_path_collection_size(paths), 3);
            assert_eq!((*scion_path_collection_first(paths)).weight, 3);

            let mut min = 1400u32;
            let found = scion_path_collection_find(
                paths,
                ScionPathPredicate { r#fn: Some(mtu_at_least), ctx: &mut min as *mut u32 as *mut c_void },
            );
            assert_eq!((*found).weight, 3);

            scion_path_collection_sort(paths, ScionPathComparator { r#fn: Some(by_weight), ctx: ptr::null_mut(), ascending: true });
            let mut len = 0usize;
            let array = scion_path_collection_as_array(paths, &mut len);
            assert_eq!(len, 3);
            let ids: Vec<u32> = (0..len).map(|i| (**array.add(i)).weight).collect();
            assert_eq!(ids, vec![1, 2, 3]);
            libc::free(array as *mut c_void);

            scion_path_collection_filter(
                paths,
                ScionPathPredicate { r#fn: Some(mtu_at_least), ctx: &mut min as *mut u32 as *mut c_void },
            );
            assert_eq!(scion_path_collection_size(paths), 2);

            // pop removes the first element
            let first = scion_path_collection_pop(paths);
            assert_eq!((*first).weight, 2);
            scion_path_free(first);
            assert_eq!(scion_path_collection_size(paths), 1);
            let last = scion_path_collection_pop(paths);
            scion_path_free(last);
            assert!(scion_path_collection_pop(paths).is_null());
            assert!(scion_path_collection_first(paths).is_null());
            scion_path_collection_free(paths);
        }
    }

    #[test]
    fn policies_through_the_c_structs() {
        let mut c = PathCollection::new();
        c.push(make_path(1, 4, 1400));
        c.push(make_path(2, 2, 1500));
        c.push(make_path(3, 2, 1200));
        let paths = into_raw(c);

        unsafe {
            (scion_policy_least_hops.r#fn.unwrap())(paths, scion_policy_least_hops.ctx);
            // Paths 2 and 3 tie; csnet's merge sort puts the later one of two equal paths first.
            assert_eq!((*scion_path_collection_first(paths)).weight, 3);
            (scion_policy_highest_mtu.r#fn.unwrap())(paths, scion_policy_highest_mtu.ctx);
            assert_eq!((*scion_path_collection_first(paths)).weight, 2);

            let mut min = 1300u32;
            let policy = scion_policy_min_mtu(&mut min);
            (policy.r#fn.unwrap())(paths, policy.ctx);
            assert_eq!(scion_path_collection_size(paths), 2);
            ptr::write_volatile(&mut min, 1450);
            (policy.r#fn.unwrap())(paths, policy.ctx);
            assert_eq!(scion_path_collection_size(paths), 1);

            // adapt() wraps the C policy
            let mut adapted = crate::ffi::policy::adapt(&policy);
            ptr::write_volatile(&mut min, 5000);
            adapted.apply(&mut *paths);
            assert_eq!(scion_path_collection_size(paths), 0);
            scion_path_collection_free(paths);
        }
    }

    #[test]
    fn print_texts() {
        let mut path = make_path(1, 4, 1400);
        path.metadata.as_mut().unwrap().interfaces = vec![
            PathInterface { id: 1, ia: Ia::parse("1-ff00:0:110").unwrap() },
            PathInterface { id: 2, ia: Ia::parse("1-ff00:0:111").unwrap() },
            PathInterface { id: 3, ia: Ia::parse("1-ff00:0:111").unwrap() },
            PathInterface { id: 4, ia: Ia::parse("1-ff00:0:112").unwrap() },
        ];
        assert_eq!(path_text(&path), "Hops: [1-ff00:0:110 1>2 1-ff00:0:111 3>4 1-ff00:0:112] MTU: 1400\n");

        let empty = Path::empty(Ia(1));
        assert_eq!(path_text(&empty), "Hops: Empty Path\n");

        let mut c = PathCollection::new();
        assert_eq!(collection_text(&c), "");
        c.push(empty);
        c.push(path);
        assert_eq!(
            collection_text(&c),
            "Available paths:\n0 Hops:\n[0]:  Hops: Empty Path\n3 Hops:\n[1]:  Hops: [1-ff00:0:110 1>2 1-ff00:0:111 3>4 1-ff00:0:112] MTU: 1400\n"
        );
    }
}
