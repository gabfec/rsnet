// Copyright 2026 ETH Zurich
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

//! Fetches and prints the paths to a destination AS with the endhost API of the local AS instead of a topology file.
//!
//! Run with
//! `cargo run --example endhost_api -- [--ca <CA file>] <URL of the endhost API> <destination ISD-AS> [<TRC directory>]`,
//! for example `cargo run --example endhost_api -- https://endhost.example.org 2-ff00:0:222`, or with the CA of a
//! private PKI `cargo run --example endhost_api -- --ca ca.pem https://192.0.2.1:8443 2-ff00:0:222`. Requires an AS
//! that offers the endhost API.

use std::path::Path;
use std::process::ExitCode;

use scion::api::{FETCH_OPT_DEBUG, Ia, Network, Topology, fetch_paths_with_options};

fn run(args: &[String], ca_file: Option<&Path>) -> Result<(), String> {
    let dst_ia = Ia::parse(&args[2]).map_err(|_| format!("Invalid destination ISD-AS: {}", args[2]))?;

    // The endhost API tells the topology the routers of the local AS, and the network fetches the paths from it
    let topology = Topology::from_endhost_api_with_ca(&args[1], None, ca_file)
        .map_err(|e| format!("Topology init failed with error code: {}", e.code()))?;
    let network = Network::from(topology);

    // With the TRCs of a directory, the network verifies the paths and leaves out those that cannot be verified
    if let Some(trc_dir) = args.get(3) {
        network.load_trcs(trc_dir).map_err(|e| format!("Loading the TRCs failed with error code: {}", e.code()))?;
    }

    let paths = fetch_paths_with_options(&network, dst_ia, FETCH_OPT_DEBUG)
        .map_err(|e| format!("Failed to fetch paths with error code: {}", e.code()))?;

    println!("\nPath lookup from {} to {}", network.topology.local_ia(), dst_ia);
    print!("{paths}");
    Ok(())
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().collect();
    // An https endhost API is verified with the CA certificates of the system, or of the PEM file of --ca
    let mut ca_file = None;
    if args.len() > 2 && args[1] == "--ca" {
        ca_file = Some(args.remove(2));
        args.remove(1);
    }

    if args.len() < 3 {
        println!(
            "Usage: {} [--ca <CA file>] <URL of the endhost API> <destination ISD-AS> [<TRC directory>]",
            args[0]
        );
        println!("The URL is https://<host>[:<port>] or http://<host>[:<port>].");
        return ExitCode::FAILURE;
    }
    match run(&args, ca_file.as_deref().map(Path::new)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("ERROR: {message}");
            ExitCode::FAILURE
        }
    }
}
