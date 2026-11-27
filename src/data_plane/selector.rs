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

//! Path selectors choose the path of a packet from a collection of paths.

use crate::common::path_collection::PathCollection;

/// Chooses a path from a collection of paths.
pub trait PathSelector: Send {
    /// Returns the index of the path to use, or `None` if the collection has no path. `current` is the index of the
    /// path that is currently in use.
    fn select(&mut self, paths: &PathCollection, current: Option<usize>) -> Option<usize>;
}

/// A selector that keeps using the current path for as long as possible. If the current path is down, it uses the
/// first path that is not down. If all paths are down, it uses the path that went down first.
#[derive(Clone, Copy, Debug, Default)]
pub struct DefaultSelector;

impl PathSelector for DefaultSelector {
    fn select(&mut self, paths: &PathCollection, current: Option<usize>) -> Option<usize> {
        let mut first_up: Option<usize> = None;
        let mut first_down: Option<usize> = None;
        for (i, path) in paths.iter().enumerate() {
            if !path.is_down() {
                if current == Some(i) {
                    return Some(i);
                }
                if first_up.is_none() {
                    first_up = Some(i);
                }
            } else if first_down.is_none_or(|d| path.down_since < paths.get(d).unwrap().down_since) {
                first_down = Some(i);
            }
        }
        first_up.or(first_down)
    }
}

impl<F> PathSelector for F
where
    F: FnMut(&PathCollection, Option<usize>) -> Option<usize> + Send,
{
    fn select(&mut self, paths: &PathCollection, current: Option<usize>) -> Option<usize> {
        self(paths, current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::path_metadata::{PathInterface, PathMetadata};
    use crate::data_plane::path::{Path, PathType};
    use crate::data_plane::scmp::{ScmpError, ScmpErrorInfo, ScmpType};
    use crate::ia::Ia;

    type Hop = (u64, u64);

    // The interfaces of the paths, each hop with its AS. The paths from AS 1 to AS 3 pass through AS 2, 4 and 5.
    const VIA_2: [Hop; 4] = [(1, 1), (2, 1), (2, 2), (3, 1)];
    const VIA_2_OTHER_INTERFACE: [Hop; 4] = [(1, 4), (2, 1), (2, 3), (3, 4)];
    const VIA_4: [Hop; 4] = [(1, 2), (4, 1), (4, 2), (3, 2)];
    const VIA_5: [Hop; 4] = [(1, 3), (5, 1), (5, 2), (3, 3)];

    fn make_path(hops: &[Hop]) -> Path {
        let mut path = Path::new(Ia(1), Ia(3), PathType::Scion, Vec::new());
        path.metadata = Some(PathMetadata {
            interfaces: hops.iter().map(|&(ia, id)| PathInterface { id, ia: Ia(ia) }).collect(),
            ..Default::default()
        });
        path
    }

    fn make_collection(hops: &[&[Hop]]) -> PathCollection {
        PathCollection::from_paths(hops.iter().map(|h| make_path(h)).collect())
    }

    fn three_paths() -> PathCollection {
        make_collection(&[&VIA_2, &VIA_4, &VIA_5])
    }

    fn select(paths: &PathCollection, current: Option<usize>) -> Option<usize> {
        DefaultSelector.select(paths, current)
    }

    fn external_interface_down(ia: u64, interface: u64) -> ScmpError<'static> {
        ScmpError {
            kind: ScmpType::EXTERNAL_INTERFACE_DOWN,
            code: 0,
            info: ScmpErrorInfo::ExternalInterfaceDown { ia: Ia(ia), interface },
            packet: &[],
        }
    }

    fn internal_connectivity_down(ia: u64, ingress_interface: u64, egress_interface: u64) -> ScmpError<'static> {
        ScmpError {
            kind: ScmpType::INTERNAL_CONNECTIVITY_DOWN,
            code: 0,
            info: ScmpErrorInfo::InternalConnectivityDown { ia: Ia(ia), ingress_interface, egress_interface },
            packet: &[],
        }
    }

    #[test]
    fn test_selector_without_paths() {
        assert_eq!(select(&PathCollection::new(), None), None);
    }

    #[test]
    fn test_selector_uses_the_first_path() {
        assert_eq!(select(&three_paths(), None), Some(0));
    }

    #[test]
    fn test_selector_keeps_the_current_path() {
        let paths = three_paths();
        assert_eq!(select(&paths, Some(1)), Some(1));
        assert_eq!(select(&paths, Some(2)), Some(2));
    }

    #[test]
    fn test_selector_switches_if_current_down() {
        let mut paths = three_paths();
        paths.mark_down(&external_interface_down(2, 2));
        let chosen = select(&paths, Some(0));
        assert_eq!(chosen, Some(1));

        paths.mark_down(&external_interface_down(4, 1));
        assert_eq!(select(&paths, chosen), Some(2));
    }

    #[test]
    fn test_selector_ignores_errors_of_other_paths() {
        let mut paths = three_paths();
        // Not a path of the collection, and the wrong AS for the interface
        paths.mark_down(&external_interface_down(7, 1));
        paths.mark_down(&external_interface_down(3, 12));
        // A path that is not in use
        paths.mark_down(&external_interface_down(4, 1));
        assert_eq!(select(&paths, Some(0)), Some(0));

        // The path that is down is skipped for a new choice
        paths.mark_down(&external_interface_down(2, 1));
        assert_eq!(select(&paths, Some(0)), Some(2));
        assert_eq!(select(&paths, None), Some(2));
    }

    #[test]
    fn test_selector_oldest_down_if_all_down() {
        let mut paths = three_paths();
        paths.mark_down(&external_interface_down(4, 1));
        paths.mark_down(&external_interface_down(5, 1));
        paths.mark_down(&external_interface_down(2, 1));

        // The clock can be too coarse to tell the errors apart, so set when each path went down
        paths.get_mut(1).unwrap().down_since = 100;
        paths.get_mut(2).unwrap().down_since = 200;
        paths.get_mut(0).unwrap().down_since = 300;
        assert_eq!(select(&paths, Some(0)), Some(1));

        // An error that affects a path again does not change when it went down
        paths.mark_down(&external_interface_down(4, 1));
        assert_eq!(select(&paths, Some(0)), Some(1));
    }

    #[test]
    fn test_selector_internal_connectivity_down() {
        let mut paths = three_paths();
        paths.mark_down(&internal_connectivity_down(2, 1, 2));

        assert!(paths.get(0).unwrap().is_down());
        assert!(!paths.get(1).unwrap().is_down());
        assert_eq!(select(&paths, Some(0)), Some(1));
    }

    #[test]
    fn test_path_is_affected_by_scmp_error() {
        let paths = three_paths();
        let other_interface = make_path(&VIA_2_OTHER_INTERFACE);

        let mut external = external_interface_down(2, 1);
        assert!(paths.get(0).unwrap().is_affected_by_scmp_error(&external));
        assert!(other_interface.is_affected_by_scmp_error(&external));
        assert!(!paths.get(1).unwrap().is_affected_by_scmp_error(&external));

        // The interface 2 belongs to another AS on the other paths
        external = external_interface_down(4, 2);
        assert!(!paths.get(0).unwrap().is_affected_by_scmp_error(&external));
        assert!(paths.get(1).unwrap().is_affected_by_scmp_error(&external));

        // The path has to pass through the AS between both interfaces, in any direction
        let mut internal = internal_connectivity_down(2, 1, 2);
        assert!(paths.get(0).unwrap().is_affected_by_scmp_error(&internal));
        assert!(!other_interface.is_affected_by_scmp_error(&internal));
        internal = internal_connectivity_down(2, 2, 1);
        assert!(paths.get(0).unwrap().is_affected_by_scmp_error(&internal));
        internal = internal_connectivity_down(2, 2, 3);
        assert!(!paths.get(0).unwrap().is_affected_by_scmp_error(&internal));
    }

    #[test]
    fn test_path_is_not_affected_by_other_errors() {
        let paths = three_paths();

        let mut error = ScmpError {
            kind: ScmpType::DESTINATION_UNREACHABLE,
            code: 0,
            info: ScmpErrorInfo::None,
            packet: &[],
        };
        assert!(!paths.get(0).unwrap().is_affected_by_scmp_error(&error));

        // A path without metadata, like the empty path
        let empty = Path::empty(Ia(1));
        error = external_interface_down(2, 1);
        assert!(!empty.is_affected_by_scmp_error(&error));
    }

    #[test]
    fn test_carry_over_keeps_marks_and_current() {
        let mut old_paths = three_paths();
        old_paths.mark_down(&external_interface_down(2, 1));
        let old_down_since = old_paths.get(0).unwrap().down_since;
        let old_current = old_paths.get(1).unwrap() as *const Path;

        // The same paths in another order, as new path objects
        let mut new_paths = make_collection(&[&VIA_5, &VIA_4, &VIA_2]);

        assert_eq!(new_paths.carry_over(&old_paths, Some(old_current)), Some(1));
        assert!(!new_paths.get(0).unwrap().is_down());
        assert!(!new_paths.get(1).unwrap().is_down());
        assert!(new_paths.get(2).unwrap().is_down());
        assert_eq!(new_paths.get(2).unwrap().down_since, old_down_since);
    }

    #[test]
    fn test_carry_over_without_the_current_path() {
        let old_paths = three_paths();
        let old_current = old_paths.get(1).unwrap() as *const Path;

        // The path in use is not part of the new paths
        let mut new_paths = make_collection(&[&VIA_2, &VIA_5]);

        assert_eq!(new_paths.carry_over(&old_paths, Some(old_current)), None);
        assert_eq!(new_paths.carry_over(&old_paths, None), None);
        // (the C test also passes no old paths; in Rust, an empty collection is the equivalent)
        assert_eq!(new_paths.carry_over(&PathCollection::new(), None), None);
    }
}
