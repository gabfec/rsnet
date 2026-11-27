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

//! The network context.

use std::sync::{Arc, Mutex};

use crate::addr::AddrFamily;
use crate::control_plane::pki::trc::Trc;
use crate::control_plane::topology::Topology;

/// A network context in SCION. Contains information about the local SCION network. It can be used to open a new
/// SCION socket or to fetch paths.
///
/// The clones of a network share its TRCs, see [`Network::load_trcs`].
#[derive(Clone, Debug)]
pub struct Network {
    pub topology: Arc<Topology>,
    /// The TRCs of the network. A network is shared between threads, so they are only accessed with the lock held.
    pub(crate) trcs: Arc<Mutex<Vec<Trc>>>,
}

impl Network {
    pub fn new(topology: Arc<Topology>) -> Network {
        Network { topology, trcs: Arc::default() }
    }

    /// The local address family of the network.
    pub fn local_addr_family(&self) -> AddrFamily {
        self.topology.local_addr_family
    }
}
