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

//! Answers every UDP packet it receives with an SCMP error, for the `scmp_error` example: receives a packet on a UDP
//! socket, then sends a "destination unreachable" error back from a raw SCMP socket on the same address.
//!
//! Run with `cargo run --example scmp_error_generator`. Needs a running local SCION network, see
//! `examples/README.md`.

use std::net::SocketAddr;
use std::process::ExitCode;

use scion::api::{Error, Network, ScmpError, ScmpErrorInfo, ScmpType, Socket, Topology};

const LISTEN_ADDR: &str = "127.0.0.100:31002";
/// The code "port unreachable" of the SCMP type "destination unreachable".
const PORT_UNREACHABLE: u8 = 4;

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

/// Receives a packet and answers it with an SCMP error.
fn reply_with_scmp_error(network: &Network, listen_addr: SocketAddr) -> Result<(), String> {
    let mut socket = Socket::new(network).map_err(failed("Socket setup"))?;
    socket.bind(listen_addr).map_err(failed("Socket bind"))?;

    let mut rx = [0u8; 200];
    let mut received = socket.recv_from(&mut rx).map_err(failed("Receive"))?;

    // The SCMP socket takes over the address of the UDP socket
    drop(socket);
    let mut socket = Socket::new_scmp(network).map_err(failed("SCMP socket setup"))?;
    socket.bind(listen_addr).map_err(failed("SCMP socket bind"))?;

    // Destination unreachable with the code port unreachable, without a quoted packet. The checksum is not set.
    let error = ScmpError {
        kind: ScmpType::DESTINATION_UNREACHABLE,
        code: PORT_UNREACHABLE,
        info: ScmpErrorInfo::None,
        packet: &[],
    };
    let mut scmp_data = vec![0u8; error.len()];
    error.serialize(&mut scmp_data).map_err(failed("Serializing the SCMP error"))?;

    received.path.reverse().map_err(failed("Reversing the path"))?;
    socket.send_to_via(&scmp_data, received.addr, received.ia, &received.path).map_err(failed("Send"))?;

    println!("Replied with SCMP error");
    Ok(())
}

fn run() -> Result<(), String> {
    println!("\nHello SCION on Linux\n");

    let topology = Topology::from_file(topology_path()).map_err(failed("Topology init"))?;
    let network = Network::from(topology);
    let listen_addr: SocketAddr = LISTEN_ADDR.parse().unwrap();

    loop {
        reply_with_scmp_error(&network, listen_addr)?;
    }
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
