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

//! AS entries of path segments.

use std::collections::HashMap;
use std::time::Duration;

use crate::common::hop_field::HopField;
use crate::control_plane::path_metadata::{GeoCoordinates, IfId, LinkType};
use crate::ia::Ia;

/// Latencies advertised by an AS, keyed by interface id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LatencyInfo {
    /// The latency between an interface and the other interfaces of the AS (intra-AS), keyed by interface id.
    pub intra: HashMap<IfId, Duration>,
    /// The latency of the link of an interface to its neighbor (inter-AS), keyed by interface id.
    pub inter: HashMap<IfId, Duration>,
}

/// Bandwidths (in kbit/s) advertised by an AS, keyed by interface id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BandwidthInfo {
    pub intra: HashMap<IfId, u64>,
    pub inter: HashMap<IfId, u64>,
}

/// The static information extension of an AS entry.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct StaticInfoExtension {
    pub latency: Option<LatencyInfo>,
    pub bandwidth: Option<BandwidthInfo>,
    pub geo: HashMap<IfId, GeoCoordinates>,
    pub link_type: HashMap<IfId, LinkType>,
    pub internal_hops: HashMap<IfId, u32>,
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathSegmentExtensions {
    pub static_info: Option<StaticInfoExtension>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HopEntry {
    pub hop_field: HopField,
    pub ingress_mtu: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerEntry {
    pub hop_field: HopField,
    pub peer: Ia,
    pub peer_interface: u16,
    pub peer_mtu: u16,
}

/// An AS entry of a path segment.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AsEntry {
    pub local: Ia,
    pub next: Ia,
    pub hop_entry: HopEntry,
    pub peer_entries: Vec<PeerEntry>,
    pub mtu: u16,
    pub extensions: PathSegmentExtensions,
}
