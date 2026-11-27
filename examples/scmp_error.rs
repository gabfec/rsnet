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

//! Catches and decodes the SCMP errors that a socket receives: sends a packet to the `scmp_error_generator` example,
//! which answers with an SCMP error.
//!
//! Run `cargo run --example scmp_error_generator` first, then `cargo run --example scmp_error`. Needs a running local
//! SCION network, see `examples/README.md`.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use scion::api::{Error, Network, ScmpError, ScmpErrorInfo, Socket, Topology};

const DST_ADDR: &str = "127.0.0.100:31002";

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

/// Prints an SCMP error with its type specific information.
fn print_scmp_error(error: &ScmpError<'_>) {
    println!("SCMP error message received (type: {}, code: {})", error.kind.0, error.code);

    match error.info {
        // Destination unreachable has no information
        ScmpErrorInfo::None => {}
        ScmpErrorInfo::PacketTooBig { mtu } => println!("  MTU: {mtu}"),
        ScmpErrorInfo::ParameterProblem { pointer } => println!("  Pointer: {pointer}"),
        ScmpErrorInfo::ExternalInterfaceDown { ia, interface } => {
            println!("  Originator: {ia}");
            println!("  Interface: {interface}");
        }
        ScmpErrorInfo::InternalConnectivityDown { ia, ingress_interface, egress_interface } => {
            println!("  Originator: {ia}");
            println!("  Ingress interface: {ingress_interface}");
            println!("  Egress interface: {egress_interface}");
        }
    }

    println!("  Quoted packet: {} bytes", error.packet.len());
}

fn run() -> Result<(), String> {
    println!("\nHello SCION on Linux\n");

    let topology = Topology::from_file(topology_path()).map_err(failed("Topology init"))?;
    // The generator runs in the local AS
    let dst_ia = topology.local_ia();
    let network = Network::from(topology);

    let dst_addr: SocketAddr = DST_ADDR.parse().unwrap();

    let mut socket = Socket::new(&network).map_err(failed("Socket setup"))?;

    // The handler is called while the socket receives, for every SCMP error
    let received_scmp = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&received_scmp);
    socket.set_scmp_error_handler(move |error| {
        print_scmp_error(error);
        handler_flag.store(true, Ordering::Relaxed);
    });

    socket.set_read_timeout(Some(Duration::from_secs(3))).map_err(failed("Setting the read timeout"))?;
    socket.connect(dst_addr, dst_ia).map_err(failed("Socket connect"))?;

    // ### Send and Receive ###
    let tx = "Hello, Scion! (from Linux)";
    let sent = socket.send(tx.as_bytes()).map_err(failed("Send"))?;
    println!("[Sent {sent} bytes]: \"{tx}\"");

    // The answer is an SCMP error, which is not returned: the receive times out
    let mut rx = [0u8; 200];
    match socket.recv(&mut rx) {
        Err(Error::WouldBlock) => {}
        Err(e) => return Err(failed("Receive")(e)),
        Ok(received) => return Err(format!("Received {received} bytes instead of an SCMP error")),
    }

    if !received_scmp.load(Ordering::Relaxed) {
        return Err("Did not receive SCMP error message".to_string());
    }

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
