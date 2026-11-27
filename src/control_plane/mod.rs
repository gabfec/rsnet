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

pub mod network;
pub mod path_metadata;
pub mod topology;
// DNS and HTTP are not available on every platform, csnet has no bootstrapper on the ESP32 either
#[cfg(not(target_os = "espidf"))]
pub mod bootstrapper;
pub mod graph;
pub mod grpc;
pub mod network_trcs;
pub mod path_fetch;
pub mod pki;
pub mod policy;
pub mod proto;
pub mod segment;
