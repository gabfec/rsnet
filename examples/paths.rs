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

//! Fetches and prints the paths from the local AS to a destination AS, like `showpaths`.
//!
//! Run with `cargo run --example paths [TRC directory]`. With a directory of TRCs, for example
//! `network/scion-testnet/topos/default/certs`, the paths are verified. Needs a running local SCION network, see
//! `examples/README.md`.

use std::process::ExitCode;

use scion::api::{Error, FETCH_OPT_DEBUG, Ia, Network, Topology, fetch_paths_with_options};

const DST_IA: Ia = Ia::new(2, 0xff00_0000_0222); // 2-ff00:0:222

/// The topology of the local AS: `topology/topology.json`, or the default topology of the repository if there is none.
fn topology_path() -> &'static str {
    let custom = concat!(env!("CARGO_MANIFEST_DIR"), "/topology/topology.json");
    if std::path::Path::new(custom).exists() {
        custom
    } else {
        concat!(env!("CARGO_MANIFEST_DIR"), "/topology/topology.default.json")
    }
}

/// Describes a failed step of the example.
fn failed(what: &'static str) -> impl FnOnce(Error) -> String {
    move |e| format!("{what} failed with error code: {} ({e})", e.code())
}

fn run() -> Result<(), String> {
    println!("\nHello SCION on Linux");

    let topology = Topology::from_file(topology_path()).map_err(failed("Topology init"))?;
    let network = Network::from(topology);

    // With the TRCs of a directory, the network verifies the paths and leaves out those that cannot be verified
    if let Some(trc_dir) = std::env::args().nth(1) {
        network.load_trcs(&trc_dir).map_err(failed("Loading the TRCs"))?;
    }

    // ### Showpaths Example ###
    let paths = fetch_paths_with_options(&network, DST_IA, FETCH_OPT_DEBUG).map_err(failed("Fetching the paths"))?;

    println!("\nPath lookup from {} to {}", network.topology.local_ia(), DST_IA);
    // The paths are printed grouped by their number of hops, one line per path
    print!("{paths}");

    println!("\nDone.");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("ERROR: {message}");
            ExitCode::FAILURE
        }
    }
}
