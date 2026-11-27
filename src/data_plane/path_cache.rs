// Copyright 2026 ETH Zurich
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

//! The paths to the destinations that a socket sends to without being connected to them, so they are not fetched for
//! every packet.

use crate::common::path_collection::PathCollection;
use crate::ia::Ia;

pub const PATH_CACHE_SIZE: usize = 8;

#[derive(Debug, Default)]
struct Entry {
    dst_ia: Ia,
    /// `None` if the entry is not used.
    paths: Option<PathCollection>,
    last_used: u64,
}

/// A cache of the paths to a few destinations. When the cache is full, the least recently used destination is
/// evicted. A new cache is empty.
#[derive(Debug, Default)]
pub struct PathCache {
    entries: [Entry; PATH_CACHE_SIZE],
    clock: u64,
}

impl PathCache {
    fn find(&self, dst_ia: Ia) -> Option<usize> {
        self.entries.iter().position(|e| e.paths.is_some() && e.dst_ia == dst_ia)
    }

    // An unused entry, or the least recently used one if all are used.
    fn free_entry(&self) -> usize {
        let mut oldest = 0;
        for (i, entry) in self.entries.iter().enumerate() {
            if entry.paths.is_none() {
                return i;
            }
            if entry.last_used < self.entries[oldest].last_used {
                oldest = i;
            }
        }
        oldest
    }

    /// Gets the paths to a destination. Returns `None` if they are not in the cache.
    pub fn get(&mut self, dst_ia: Ia) -> Option<&mut PathCollection> {
        let i = self.find(dst_ia)?;
        self.clock += 1;
        let entry = &mut self.entries[i];
        entry.last_used = self.clock;
        entry.paths.as_mut()
    }

    /// Gets the paths to a destination without marking them as used.
    pub fn peek(&self, dst_ia: Ia) -> Option<&PathCollection> {
        self.entries[self.find(dst_ia)?].paths.as_ref()
    }

    /// Adds the paths to a destination. They replace the paths that the destination had.
    pub fn put(&mut self, dst_ia: Ia, paths: PathCollection) -> &mut PathCollection {
        let i = self.find(dst_ia).unwrap_or_else(|| self.free_entry());
        self.clock += 1;
        let entry = &mut self.entries[i];
        entry.dst_ia = dst_ia;
        entry.last_used = self.clock;
        entry.paths.insert(paths)
    }

    /// Drops all the paths of the cache, which is then empty.
    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            entry.paths = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collection() -> PathCollection {
        PathCollection::default()
    }

    #[test]
    fn path_cache_empty() {
        let mut cache = PathCache::default();
        assert!(cache.get(Ia(1)).is_none());
    }

    #[test]
    fn path_cache_put_and_get() {
        let mut cache = PathCache::default();
        let paths = cache.put(Ia(1), collection()) as *const PathCollection;
        assert!(std::ptr::eq(cache.get(Ia(1)).unwrap(), paths));
        assert!(cache.get(Ia(2)).is_none());
    }

    #[test]
    fn path_cache_put_replaces_the_paths() {
        let mut cache = PathCache::default();
        cache.put(Ia(1), collection());
        let mut new_paths = collection();
        new_paths.push(crate::data_plane::path::Path::empty(Ia(1)));
        cache.put(Ia(1), new_paths);
        assert_eq!(cache.get(Ia(1)).unwrap().len(), 1);
        // The destination is in one entry only
        cache.clear();
        assert!(cache.get(Ia(1)).is_none());
    }

    #[test]
    fn path_cache_evicts_the_least_recently_used() {
        // Fill the cache with the destinations 1 to PATH_CACHE_SIZE, in this order of use
        let mut cache = PathCache::default();
        for ia in 1..=PATH_CACHE_SIZE as u64 {
            cache.put(Ia(ia), collection());
        }

        // Destination 1 is the least recently used. Getting it makes it the most recently used, so 2 becomes the least.
        assert!(cache.get(Ia(1)).is_some());

        // The cache is full, so adding one more destination evicts the least recently used one, 2
        cache.put(Ia(PATH_CACHE_SIZE as u64 + 1), collection());

        // Only destination 2 is gone, 1 is kept because it was used again
        assert!(cache.get(Ia(1)).is_some());
        assert!(cache.get(Ia(2)).is_none());
        for ia in 3..=PATH_CACHE_SIZE as u64 + 1 {
            assert!(cache.get(Ia(ia)).is_some());
        }
    }

    #[test]
    fn path_cache_clear() {
        let mut cache = PathCache::default();
        cache.put(Ia(1), collection());
        cache.clear();
        assert!(cache.get(Ia(1)).is_none());
    }
}
