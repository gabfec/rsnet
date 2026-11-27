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

//! Path selection policies: functions that sort or filter a collection of paths.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::time::Duration;

use crate::common::path_collection::PathCollection;
use crate::data_plane::path::Path;

/// A path selection policy. It reorders and/or filters the paths of a collection; the first path of the collection
/// afterwards is the preferred one.
pub trait PathPolicy: Send {
    fn apply(&mut self, paths: &mut PathCollection);
}

impl<F: FnMut(&mut PathCollection) + Send> PathPolicy for F {
    fn apply(&mut self, paths: &mut PathCollection) {
        self(paths)
    }
}

/// Prefers paths with a high MTU. Ties are broken by the number of hops (fewer hops first).
pub struct HighestMtu;

/// Prefers paths with few hops.
pub struct LeastHops;

/// Prefers paths with a low latency. Paths whose latency is not completely known come after the paths for which it
/// is, ordered by the number of hops.
pub struct LowestLatency;

/// Prefers paths with a high bandwidth (the smallest bandwidth on the path). Paths whose bandwidth is not completely
/// known come after the paths for which it is, ordered by the number of hops (fewer hops first).
pub struct HighestBandwidth;

/// Removes the paths with an MTU smaller than the given one.
pub struct MinMtu(pub u32);

fn ordering(a: usize, b: usize) -> Ordering {
    a.cmp(&b)
}

fn compare_hops(a: &Path, b: &Path) -> Ordering {
    ordering(a.num_hops(), b.num_hops())
}

fn mtu(path: &Path) -> u32 {
    path.metadata.as_ref().map_or(0, |m| m.mtu)
}

fn compare_mtu(a: &Path, b: &Path) -> Ordering {
    match mtu(a).cmp(&mtu(b)) {
        // use hop count as secondary sorting criteria
        Ordering::Equal => compare_hops(a, b).reverse(),
        ord => ord,
    }
}

fn address(path: &Path) -> usize {
    path as *const Path as usize
}

/// The total latency of the path, if the latency of every hop is known.
fn total_latency(path: &Path) -> Option<Duration> {
    let meta = path.metadata.as_ref()?;
    if meta.latencies.is_empty() {
        return None;
    }
    let mut total = Duration::ZERO;
    for j in 0..meta.interfaces.len().saturating_sub(1) {
        // Set total latency to unknown if entry is missing
        total += meta.latencies.get(j).copied().flatten()?;
    }
    Some(total)
}

/// The smallest bandwidth on the path, if the bandwidth of every hop is known.
fn min_bandwidth(path: &Path) -> Option<u64> {
    let meta = path.metadata.as_ref()?;
    if meta.bandwidths.is_empty() {
        return None;
    }
    let mut min = u64::MAX;
    for j in 0..meta.interfaces.len().saturating_sub(1) {
        let bandwidth = meta.bandwidths.get(j).copied().flatten().filter(|b| *b != 0)?;
        min = min.min(bandwidth);
    }
    if min == u64::MAX { None } else { Some(min) }
}

impl PathPolicy for LeastHops {
    fn apply(&mut self, paths: &mut PathCollection) {
        paths.sort_by(true, compare_hops);
    }
}

impl PathPolicy for HighestMtu {
    fn apply(&mut self, paths: &mut PathCollection) {
        paths.sort_by(false, compare_mtu);
    }
}

impl PathPolicy for LowestLatency {
    fn apply(&mut self, paths: &mut PathCollection) {
        let totals: HashMap<usize, Duration> =
            paths.iter().filter_map(|p| total_latency(p).map(|l| (address(p), l))).collect();
        paths.sort_by(true, |a, b| {
            match (totals.get(&address(a)), totals.get(&address(b))) {
                (Some(one), Some(two)) => match one.cmp(two) {
                    Ordering::Equal => {}
                    ord => return ord,
                },
                (Some(_), None) => return Ordering::Less,
                (None, Some(_)) => return Ordering::Greater,
                (None, None) => {}
            }
            // use hop count as secondary sorting criteria
            compare_hops(a, b)
        });
    }
}

impl PathPolicy for HighestBandwidth {
    fn apply(&mut self, paths: &mut PathCollection) {
        let bandwidths: HashMap<usize, u64> =
            paths.iter().filter_map(|p| min_bandwidth(p).map(|b| (address(p), b))).collect();
        paths.sort_by(false, |a, b| {
            match (bandwidths.get(&address(a)), bandwidths.get(&address(b))) {
                (Some(one), Some(two)) => match one.cmp(two) {
                    Ordering::Equal => {}
                    ord => return ord,
                },
                (Some(_), None) => return Ordering::Greater,
                (None, Some(_)) => return Ordering::Less,
                (None, None) => {}
            }
            // use hop count as secondary sorting criteria
            compare_hops(a, b).reverse()
        });
    }
}

impl PathPolicy for MinMtu {
    fn apply(&mut self, paths: &mut PathCollection) {
        let min = self.0;
        paths.retain(|p| mtu(p) >= min);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::path_metadata::{PathInterface, PathMetadata};
    use crate::data_plane::path::PathType;
    use crate::ia::Ia;

    // A SCION path with interfaces_len interfaces (so interfaces_len / 2 + 1 hops) and no latency or bandwidth
    // info. The weight identifies the path.
    fn add_path(collection: &mut PathCollection, id: u32, interfaces_len: usize, mtu: u32) {
        let mut path = Path::new(Ia(0), Ia(0), PathType::Scion, Vec::new());
        path.weight = id;
        path.metadata = Some(PathMetadata {
            interfaces: vec![PathInterface { id: 0, ia: Ia(0) }; interfaces_len],
            mtu,
            ..Default::default()
        });
        collection.push(path);
    }

    // One entry per hop between consecutive interfaces. -1 marks the latency as unset.
    fn set_latencies(collection: &mut PathCollection, id: u32, microseconds: &[i64]) {
        let path = collection.iter_mut().find(|p| p.weight == id).unwrap();
        path.metadata.as_mut().unwrap().latencies =
            microseconds.iter().map(|us| u64::try_from(*us).ok().map(Duration::from_micros)).collect();
    }

    // One entry per hop between consecutive interfaces. 0 marks the bandwidth as unset.
    fn set_bandwidths(collection: &mut PathCollection, id: u32, bandwidths: &[u64]) {
        let path = collection.iter_mut().find(|p| p.weight == id).unwrap();
        path.metadata.as_mut().unwrap().bandwidths =
            bandwidths.iter().map(|b| if *b == 0 { None } else { Some(*b) }).collect();
    }

    fn assert_order(collection: &PathCollection, expected: &[u32]) {
        let ids: Vec<u32> = collection.iter().map(|p| p.weight).collect();
        assert_eq!(ids, expected);
    }

    #[test]
    fn test_policy_least_hops() {
        let mut c = PathCollection::new();
        add_path(&mut c, 4, 6, 1280);
        add_path(&mut c, 2, 2, 1280);
        add_path(&mut c, 3, 4, 1280);

        LeastHops.apply(&mut c);

        assert_order(&c, &[2, 3, 4]);
    }

    #[test]
    fn test_policy_highest_mtu() {
        let mut c = PathCollection::new();
        add_path(&mut c, 1, 2, 1280);
        add_path(&mut c, 2, 2, 1500);
        add_path(&mut c, 3, 2, 1400);

        HighestMtu.apply(&mut c);

        assert_order(&c, &[2, 3, 1]);
    }

    #[test]
    fn test_policy_highest_mtu_tie_prefers_fewer_hops() {
        let mut c = PathCollection::new();
        add_path(&mut c, 3, 4, 1400);
        add_path(&mut c, 2, 2, 1400);

        HighestMtu.apply(&mut c);

        assert_order(&c, &[2, 3]);
    }

    // Paths with a fully known latency come first, lowest total first. The rest follow, fewest hops first.
    #[test]
    fn test_policy_lowest_latency() {
        let mut c = PathCollection::new();
        add_path(&mut c, 1, 4, 1400); // slow
        set_latencies(&mut c, 1, &[10000, 10000, 10000]);
        add_path(&mut c, 2, 4, 1400); // fast
        set_latencies(&mut c, 2, &[2000, 2000, 2000]);
        add_path(&mut c, 3, 4, 1400); // partially known
        set_latencies(&mut c, 3, &[5000, -1, 5000]);
        add_path(&mut c, 4, 2, 1400); // no latencies

        LowestLatency.apply(&mut c);

        assert_order(&c, &[2, 1, 4, 3]);
    }

    // Paths with a fully known bandwidth come first, highest bottleneck first. The rest follow, fewest hops first.
    #[test]
    fn test_policy_highest_bandwidth() {
        let mut c = PathCollection::new();
        add_path(&mut c, 1, 4, 1400); // bottleneck
        set_bandwidths(&mut c, 1, &[1000, 500, 1000]);
        add_path(&mut c, 2, 4, 1400); // wide
        set_bandwidths(&mut c, 2, &[2000, 2000, 2000]);
        add_path(&mut c, 3, 4, 1400); // partially known
        set_bandwidths(&mut c, 3, &[800, 0, 800]);
        add_path(&mut c, 4, 2, 1400); // no bandwidths

        HighestBandwidth.apply(&mut c);

        assert_order(&c, &[2, 1, 4, 3]);
    }

    #[test]
    fn test_policy_min_mtu() {
        let mut c = PathCollection::new();
        add_path(&mut c, 1, 2, 1280);
        add_path(&mut c, 2, 2, 1500);
        add_path(&mut c, 3, 2, 1400);

        MinMtu(1400).apply(&mut c);

        assert_order(&c, &[2, 3]);
    }

    #[test]
    fn closures_are_policies() {
        let mut c = PathCollection::new();
        add_path(&mut c, 1, 2, 1280);
        add_path(&mut c, 2, 2, 1500);
        let mut policy: Box<dyn PathPolicy> = Box::new(|paths: &mut PathCollection| {
            paths.retain(|p| p.weight == 2);
        });
        policy.apply(&mut c);
        assert_order(&c, &[2]);
    }
}
