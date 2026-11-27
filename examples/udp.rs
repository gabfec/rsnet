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

//! Sends a UDP packet over SCION and waits for the answer. The Rust version of `udp.c`.
//!
//! Run with `cargo run --example udp [topology file]`. Needs a running local SCION network, see the README.

use std::process::ExitCode;
use std::sync::Arc;

use scion::api::{Ia, Network, Socket, Topology};

fn run() -> scion::api::Result<()> {
    println!("\nHello SCION on Linux\n");

    let topology_path = std::env::args().nth(1).unwrap_or_else(|| "../topology/topology.json".to_string());
    let topology = Arc::new(Topology::from_file(&topology_path)?);
    let network = Network::new(topology);

    let src_addr = "127.0.0.100:0".parse().unwrap();
    let dst_addr = "[fd00:f00d:cafe::7f00:55]:31000".parse().unwrap();
    let dst_ia = Ia::parse("2-ff00:0:222")?;

    let mut socket = Socket::new(&network)?;
    socket.bind(src_addr)?;
    socket.connect(dst_addr, dst_ia)?;

    // ### Send and Receive ###
    let tx = b"Hello, Scion! (from Linux)";
    let sent = socket.send(tx)?;
    println!("[Sent {} bytes]: \"{}\"", sent, String::from_utf8_lossy(tx));

    let mut rx = [0u8; 200];
    let received = socket.recv(&mut rx)?;
    println!("[Received {} bytes]: \"{}\"", received, String::from_utf8_lossy(&rx[..received]));

    println!("\nDone.");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("ERROR: {} (error code: {})", e, e.code());
            ExitCode::FAILURE
        }
    }
}
