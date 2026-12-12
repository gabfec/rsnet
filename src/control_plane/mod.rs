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

//! The control plane: topology, segment lookup, path construction and path policies.
//!
//! The requests that a network makes to the control plane of its local AS ([`fetch_segments`], [`fetch_chain`] and
//! [`fetch_trc`]) are made with the API of the control plane of its topology, which implements them in its own module:
//! the control service in [`control_service`] and the endhost API in [`endhost`].

pub mod network;
pub mod path_metadata;
pub mod topology;
pub mod control_service;
pub mod endhost_api;
pub mod graph;
pub mod network_trcs;
pub mod path_fetch;
pub mod pki;
pub mod policy;
pub mod proto;
pub mod segment;

use std::net::SocketAddr;

use crate::control_plane::network::Network;
use crate::control_plane::pki::cert_chain::CertChain;
use crate::control_plane::pki::trc::Trc;
use crate::control_plane::segment::SegmentList;
use crate::error::Result;
use crate::ia::Ia;

/// The up, core and down path segments that the paths from a source AS to a destination AS are built from.
#[derive(Clone, Debug, PartialEq)]
pub struct Segments {
    pub ups: SegmentList,
    pub cores: SegmentList,
    pub downs: SegmentList,
}

/// An API of the control plane: the requests that a network makes to the control plane of its local AS. The topology
/// of the network has the API, which only the function that creates the topology refers to, so that a statically
/// linked application contains only the APIs that it uses.
pub(crate) trait ControlPlane: Send + Sync + std::fmt::Debug {
    /// See [`fetch_segments`].
    fn fetch_segments(&self, network: &Network, src: Ia, dst: Ia) -> Result<Segments>;
    /// See [`fetch_chain`].
    fn fetch_chain(&self, network: &Network, ia: Ia, subject_key_id: &[u8], now: i64) -> Result<CertChain>;
    /// See [`fetch_trc`].
    fn fetch_trc(&self, network: &Network, isd: u16, base: u64, serial: u64) -> Result<Trc>;

    /// The address of the control service, if the API is the control service.
    fn control_service_addr(&self) -> Option<SocketAddr> {
        None
    }
}

/// Fetches the up, core and down path segments that the paths from a source AS to another destination AS are built
/// from. A list is empty if the paths need no segments of its type.
pub fn fetch_segments(network: &Network, src: Ia, dst: Ia) -> Result<Segments> {
    network.topology.control_plane.fetch_segments(network, src, dst)
}

/// Fetches the certificate chains of an AS with a subject key ID, and returns the first one that the network verifies
/// at a time, see [`Network::verify_requested_chain`]. Returns [`crate::error::Error::CertChainUnverified`] if none of
/// them can be verified.
pub fn fetch_chain(network: &Network, ia: Ia, subject_key_id: &[u8], now: i64) -> Result<CertChain> {
    network.topology.control_plane.fetch_chain(network, ia, subject_key_id, now)
}

/// Fetches a TRC of an ISD with a base and a serial number. Returns [`crate::error::Error::TrcInvalid`] if the
/// control plane does not have it.
pub fn fetch_trc(network: &Network, isd: u16, base: u64, serial: u64) -> Result<Trc> {
    network.topology.control_plane.fetch_trc(network, isd, base, serial)
}
