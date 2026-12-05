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

//! The local topology: how to reach the SCION infrastructure of the local AS.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::addr::AddrFamily;
use crate::control_plane::ControlPlane;
use crate::control_plane::path_metadata::IfId;
use crate::error::{Error, Result};
use crate::ia::Ia;

/// Matches any interface when determining the next underlay hop.
pub const INTERFACE_ANY: IfId = 0;

/// A border router of the local AS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BorderRouter {
    /// The ids of the interfaces of the border router.
    pub ifids: Vec<IfId>,
    /// The underlay address of the border router.
    pub addr: SocketAddr,
}

/// A topology context in SCION. Contains information about how to reach the SCION infrastructure.
///
/// The function that creates a topology chooses the API of the control plane of the local AS that the networks of the
/// topology use: [`Topology::from_file`] the control service with a topology file, [`Topology::from_endhost_api`] the
/// endhost API.
#[derive(Clone, Debug)]
pub struct Topology {
    pub ia: Ia,
    pub local_core: bool,
    pub local_addr_family: AddrFamily,
    pub border_routers: Vec<BorderRouter>,
    /// The API of the control plane of the local AS.
    pub(crate) control_plane: Arc<dyn ControlPlane>,
}

impl Topology {
    /// The IA of the local AS.
    pub fn local_ia(&self) -> Ia {
        self.ia
    }

    /// The address of the control service, if it is the API of the control plane of the topology.
    pub fn control_service_addr(&self) -> Option<SocketAddr> {
        self.control_plane.control_service_addr()
    }

    /// Whether the local AS is a core AS.
    pub fn is_local_as_core(&self) -> bool {
        self.local_core
    }

    /// The underlay address of the next hop for the given interface. For `INTERFACE_ANY` an arbitrary border router is
    /// used.
    pub fn next_underlay_hop(&self, ifid: IfId) -> Result<SocketAddr> {
        for br in &self.border_routers {
            if ifid == INTERFACE_ANY {
                return Ok(br.addr);
            }
            if br.ifids.contains(&ifid) {
                return Ok(br.addr);
            }
        }
        Err(Error::TopologyInvalid)
    }
}
