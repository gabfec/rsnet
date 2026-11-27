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

//! Bootstraps the topology of the local AS with DNS, stores it in `bootstrapped_topology.json` and prints the IA of
//! the local AS.
//!
//! Run with `cargo run --example bootstrapper`. Needs a network in which DNS bootstrapping is configured, see
//! `examples/README.md`.

use std::process::ExitCode;

use scion::api::{Topology, bootstrap};

const TOPOLOGY_PATH: &str = "bootstrapped_topology.json";

fn run() -> Result<(), String> {
    println!("\nHello SCION on Linux\n");

    bootstrap(TOPOLOGY_PATH).map_err(|e| format!("bootstrapping failed ({e})"))?;

    let topology =
        Topology::from_file(TOPOLOGY_PATH).map_err(|e| format!("failed to load topology from file ({e})"))?;
    println!("The local IA is: {}", topology.local_ia());

    println!("Done");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("Error: {message}");
            ExitCode::FAILURE
        }
    }
}
