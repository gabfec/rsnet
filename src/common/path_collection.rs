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

//! A collection of paths.

use std::cmp::Ordering;

use crate::data_plane::path::{Path, PathType};

/// An ordered collection of paths.
///
/// Every path is boxed, so that the address of a path does not change when the collection is sorted or filtered. The
/// C API relies on that to hand out stable `struct scion_path *` pointers.
#[derive(Debug, Default)]
pub struct PathCollection {
    paths: Vec<Box<Path>>,
}

impl PathCollection {
    pub fn new() -> PathCollection {
        PathCollection { paths: Vec::new() }
    }

    pub fn from_paths(paths: Vec<Path>) -> PathCollection {
        PathCollection { paths: paths.into_iter().map(Box::new).collect() }
    }

    pub fn push(&mut self, path: Path) {
        self.paths.push(Box::new(path));
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Path> {
        self.paths.iter().map(|p| &**p)
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut Path> {
        self.paths.iter_mut().map(|p| &mut **p)
    }

    pub fn get(&self, index: usize) -> Option<&Path> {
        self.paths.get(index).map(|p| &**p)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut Path> {
        self.paths.get_mut(index).map(|p| &mut **p)
    }

    /// The first path of the collection.
    pub fn first(&self) -> Option<&Path> {
        self.get(0)
    }

    /// Removes and returns the last path of the collection.
    pub fn pop(&mut self) -> Option<Box<Path>> {
        self.paths.pop()
    }

    /// Removes and returns the path at `index`.
    pub fn remove(&mut self, index: usize) -> Option<Box<Path>> {
        if index < self.paths.len() { Some(self.paths.remove(index)) } else { None }
    }

    /// Returns the first path for which the predicate is true.
    pub fn find(&self, mut predicate: impl FnMut(&Path) -> bool) -> Option<&Path> {
        self.iter().find(|p| predicate(p))
    }

    /// Returns the index of the first path for which the predicate is true.
    pub fn position(&self, mut predicate: impl FnMut(&Path) -> bool) -> Option<usize> {
        self.iter().position(|p| predicate(p))
    }

    /// Sorts the paths with the merge sort of csnet (`scion_list_sort`), so the order of paths that compare equal is
    /// identical to the C library: the comparator is applied as given if `ascending` is true, reversed otherwise.
    pub fn sort_by(&mut self, ascending: bool, mut cmp: impl FnMut(&Path, &Path) -> Ordering) {
        let paths = std::mem::take(&mut self.paths);
        self.paths = merge_sort(paths, ascending, &mut cmp);
    }

    /// Keeps only the paths for which the predicate is true.
    pub fn retain(&mut self, mut predicate: impl FnMut(&Path) -> bool) {
        self.paths.retain(|p| predicate(p));
    }

    /// The raw pointers to all paths. They stay valid until the path is removed from the collection or the
    /// collection is dropped.
    pub fn as_ptrs(&mut self) -> Vec<*mut Path> {
        self.paths.iter_mut().map(|p| &mut **p as *mut Path).collect()
    }

    /// Consumes the collection and returns its paths.
    pub fn into_paths(self) -> Vec<Path> {
        self.paths.into_iter().map(|p| *p).collect()
    }

    /// Takes over the down marks of the old paths to the paths that are the same. Returns the index of the new path
    /// that is the same as the old current path (which is `old_current`, an index into `old_paths`).
    pub fn carry_over(&mut self, old: &PathCollection, old_current: Option<*const Path>) -> Option<usize> {
        let mut new_current = None;
        for (i, new_path) in self.paths.iter_mut().enumerate() {
            for old_path in old.iter() {
                if new_path.is_same(old_path) {
                    new_path.down_since = old_path.down_since;
                    if old_current == Some(old_path as *const Path) {
                        new_current = Some(i);
                    }
                    break;
                }
            }
        }
        new_current
    }
}

/// Formats the paths like `scion_path_collection_print`: one line per path, grouped by the number of hops, for
/// example
///
/// ```text
/// Available paths:
/// 3 Hops:
/// [0]:  Hops: [1-ff00:0:110 1>2 1-ff00:0:111 3>4 1-ff00:0:112] MTU: 1400
/// ```
///
/// Every line ends with a newline. An empty collection is formatted as the empty string.
impl std::fmt::Display for PathCollection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_empty() {
            return Ok(());
        }
        writeln!(f, "Available paths:")?;
        let mut length = 0;
        for (i, path) in self.iter().enumerate() {
            if path.path_type == PathType::Empty {
                if i == 0 {
                    writeln!(f, "0 Hops:")?;
                }
            } else {
                if path.metadata.as_ref().is_none_or(|m| m.interfaces.is_empty()) {
                    writeln!(
                        f,
                        "[{}]: Path priniting unavailable due to missing metadata.                     (IMPORTANT: deserialized paths can never be printed as the metadata is never present)",
                        i
                    )?;
                    continue;
                }
                let current_length = path.num_hops();
                if current_length > length {
                    length = current_length;
                    writeln!(f, "{} Hops:", length)?;
                }
            }
            writeln!(f, "[{}]:  {}", i, path)?;
        }
        Ok(())
    }
}

impl IntoIterator for PathCollection {
    type Item = Path;
    type IntoIter = std::vec::IntoIter<Path>;

    fn into_iter(self) -> Self::IntoIter {
        self.into_paths().into_iter()
    }
}

// The merge sort of csnet's list: the left half has ceil(n / 2) elements, and on a tie the right element goes first.
fn merge_sort(
    mut items: Vec<Box<Path>>,
    ascending: bool,
    cmp: &mut impl FnMut(&Path, &Path) -> Ordering,
) -> Vec<Box<Path>> {
    if items.len() <= 1 {
        return items;
    }
    let right = items.split_off(items.len().div_ceil(2));
    let left = merge_sort(items, ascending, cmp);
    let right = merge_sort(right, ascending, cmp);

    let mut merged = Vec::with_capacity(left.len() + right.len());
    let mut left = left.into_iter().peekable();
    let mut right = right.into_iter().peekable();
    loop {
        match (left.peek(), right.peek()) {
            (Some(l), Some(r)) => {
                let ord = cmp(l, r);
                let take_left = (ord == Ordering::Less && ascending) || (ord == Ordering::Greater && !ascending);
                merged.push(if take_left { left.next() } else { right.next() }.unwrap());
            }
            (Some(_), None) => merged.push(left.next().unwrap()),
            (None, Some(_)) => merged.push(right.next().unwrap()),
            (None, None) => break,
        }
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ia::Ia;

    fn path(weight: u32) -> Path {
        let mut p = Path::new(Ia(1), Ia(2), PathType::Scion, Vec::new());
        p.weight = weight;
        p
    }

    fn collection(weights: &[u32]) -> PathCollection {
        PathCollection::from_paths(weights.iter().map(|&w| path(w)).collect())
    }

    fn weights(c: &PathCollection) -> Vec<u32> {
        c.iter().map(|p| p.weight).collect()
    }

    #[test]
    fn basic_ops() {
        let mut c = collection(&[3, 1, 2]);
        assert_eq!(c.len(), 3);
        assert_eq!(c.first().unwrap().weight, 3);
        assert_eq!(c.find(|p| p.weight == 1).unwrap().weight, 1);
        assert!(c.find(|p| p.weight == 9).is_none());
        assert_eq!(c.pop().unwrap().weight, 2);
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn sort_and_filter() {
        let mut c = collection(&[3, 1, 2]);
        c.sort_by(true, |a, b| a.weight.cmp(&b.weight));
        assert_eq!(weights(&c), [1, 2, 3]);
        c.sort_by(false, |a, b| a.weight.cmp(&b.weight));
        assert_eq!(weights(&c), [3, 2, 1]);
        c.retain(|p| p.weight != 2);
        assert_eq!(weights(&c), [3, 1]);
    }

    #[test]
    fn pointers_stay_stable_when_sorting() {
        let mut c = collection(&[3, 1, 2]);
        let ptrs = c.as_ptrs();
        c.sort_by(true, |a, b| a.weight.cmp(&b.weight));
        let sorted = c.as_ptrs();
        assert_eq!(sorted, [ptrs[1], ptrs[2], ptrs[0]]);
    }

    #[test]
    fn empty_collection() {
        let mut c = PathCollection::new();
        assert!(c.is_empty());
        assert!(c.first().is_none());
        assert!(c.pop().is_none());
    }

    #[test]
    fn display_groups_the_paths_by_hops() {
        use crate::control_plane::path_metadata::{PathInterface, PathMetadata};

        let mut c = PathCollection::new();
        assert_eq!(c.to_string(), "");

        let mut two_hops = path(0);
        two_hops.metadata = Some(PathMetadata {
            interfaces: vec![PathInterface { id: 1, ia: Ia(1) }, PathInterface { id: 2, ia: Ia(2) }],
            mtu: 1500,
            ..Default::default()
        });
        c.push(Path::empty(Ia(1)));
        c.push(two_hops.clone());
        c.push(two_hops);
        c.push(path(0));
        assert_eq!(
            c.to_string(),
            "Available paths:\n0 Hops:\n[0]:  Hops: Empty Path\n2 Hops:\n[1]:  Hops: [0-1 1>2 0-2] MTU: 1500\n\
             [2]:  Hops: [0-1 1>2 0-2] MTU: 1500\n[3]: Path priniting unavailable due to missing metadata.\
             \x20                    (IMPORTANT: deserialized paths can never be printed as the metadata is never present)\n"
        );
    }
}
