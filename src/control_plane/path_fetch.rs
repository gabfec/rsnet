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

//! Fetching the paths to a destination AS.

use crate::common::path_collection::PathCollection;
use crate::control_plane::graph;
use crate::control_plane::network::Network;
use crate::control_plane::segment;
use crate::data_plane::path::Path;
use crate::error::Result;
use crate::ia::Ia;

/// The path fetching option that enables debug output.
pub const FETCH_OPT_DEBUG: u32 = 1;

/// Returns the available paths between the local AS and the destination AS by fetching the required path segments
/// from the control service of the local AS.
pub fn fetch(network: &Network, dst: Ia, opt: u32) -> Result<PathCollection> {
    let topology = &*network.topology;
    let src = topology.ia;

    if src == dst {
        return Ok(PathCollection::from_paths(vec![Path::empty(src)]));
    }

    let src_is_core = topology.is_local_as_core();
    let dst_is_core = segment::dst_core_check(topology, src, dst)?;
    let split = segment::split_segments(src, src_is_core, dst, dst_is_core)?;

    let lookup = |request: Option<(Ia, Ia)>| match request {
        Some((from, to)) => segment::path_segments_lookup(network, from, to),
        None => Ok(Vec::new()),
    };
    let ups = lookup(split.up)?;
    let cores = lookup(split.core)?;
    let downs = lookup(split.down)?;

    let paths = graph::build_paths(src, dst, topology, &ups, &cores, &downs, opt)?;
    Ok(PathCollection::from_paths(paths))
}
