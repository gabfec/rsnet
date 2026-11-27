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

//! Sends a UDP packet over SCION and waits for the answer.
//!
//! Run with `cargo run --example udp [topology file]`. Needs a running local SCION network and
//! `scripts/run-testserver.sh`, see `examples/README.md`.

use std::net::SocketAddr;
use std::process::ExitCode;

use scion::api::{Error, Ia, Network, Socket, Topology};

const DST_ADDR: &str = "[fd00:f00d:cafe::7f00:55]:31000";
const DST_IA: Ia = Ia::new(2, 0xff00_0000_0222); // 2-ff00:0:222

/// The topology of the local AS: `topology/topology.json`, or the default topology of the repository if there is none.
fn default_topology_path() -> &'static str {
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
    println!("\nHello SCION on Linux\n");

    let topology_path = std::env::args().nth(1).unwrap_or_else(|| default_topology_path().to_string());
    let topology = Topology::from_file(&topology_path).map_err(failed("Topology init"))?;
    let network = Network::from(topology);

    let src_addr: SocketAddr = "127.0.0.100:0".parse().unwrap();
    let dst_addr: SocketAddr = DST_ADDR.parse().unwrap();

    let mut socket = Socket::new(&network).map_err(failed("Socket setup"))?;
    socket.bind(src_addr).map_err(failed("Socket bind"))?;
    socket.connect(dst_addr, DST_IA).map_err(failed("Socket connect"))?;

    // ### Send and Receive ###
    let tx = "Hello, Scion! (from Linux)";
    let sent = socket.send(tx.as_bytes()).map_err(failed("Send"))?;
    println!("[Sent {sent} bytes]: \"{tx}\"");

    let mut rx = [0u8; 200];
    let received = socket.recv(&mut rx).map_err(failed("Receive"))?;
    println!("[Received {received} bytes]: \"{}\"", String::from_utf8_lossy(&rx[..received]));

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
