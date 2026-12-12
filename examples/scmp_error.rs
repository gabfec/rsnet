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

//! Catches and decodes the SCMP errors that a socket receives: sends a packet to a server, which answers with an SCMP
//! error. With `--server`, it is that server, and answers every packet with an SCMP error.
//!
//! Run `cargo run --example scmp_error -- --server` in one terminal, then `cargo run --example scmp_error` in another.
//! Needs a running local SCION network, see `examples/README.md`.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use scion::api::{Error, Ia, Network, ScmpError, ScmpErrorInfo, ScmpType, Socket, Topology};

/// The address of the server, in the local AS.
const SERVER_ADDR: &str = "127.0.0.100:31002";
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

/// The client: sends a packet to the server, which answers with an SCMP error instead of a packet.
fn catch_scmp_error(network: &Network, server_addr: SocketAddr, server_ia: Ia) -> Result<(), String> {
    let mut socket = Socket::new(network).map_err(failed("Socket setup"))?;

    // The handler is called while the socket receives, for every SCMP error
    let received_scmp = Arc::new(AtomicBool::new(false));
    let handler_flag = Arc::clone(&received_scmp);
    socket.set_scmp_error_handler(move |error| {
        print_scmp_error(error);
        handler_flag.store(true, Ordering::Relaxed);
    });

    socket.set_read_timeout(Some(Duration::from_secs(3))).map_err(failed("Setting the read timeout"))?;
    socket.connect(server_addr, server_ia).map_err(failed("Socket connect"))?;

    let tx = "Hello, Scion! (from Linux)";
    let sent = socket.send(tx.as_bytes()).map_err(failed("Send"))?;
    println!("[Sent {sent} bytes]: \"{tx}\"");

    // No packet arrives, but the receive hands the SCMP error to the handler, and times out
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

/// The server: answers every packet with an SCMP error, from the host the packet was sent to.
fn reply_with_scmp_errors(network: &Network, server_addr: SocketAddr) -> Result<(), String> {
    // The UDP socket receives the packets, and the SCMP socket answers them
    let mut udp_socket = Socket::new(network).map_err(failed("Socket setup"))?;
    udp_socket.bind(server_addr).map_err(failed("Socket bind"))?;

    // SCMP has no ports, so the SCMP socket takes any free port of the server's host
    let mut scmp_socket = Socket::new_scmp(network).map_err(failed("SCMP socket setup"))?;
    let mut scmp_addr = server_addr;
    scmp_addr.set_port(0);
    scmp_socket.bind(scmp_addr).map_err(failed("SCMP socket bind"))?;

    // Destination unreachable with the code port unreachable, without a quoted packet. The checksum is not set.
    let error = ScmpError {
        kind: ScmpType::DESTINATION_UNREACHABLE,
        code: PORT_UNREACHABLE,
        info: ScmpErrorInfo::None,
        packet: &[],
    };
    let mut scmp_data = vec![0u8; error.len()];
    error.serialize(&mut scmp_data).map_err(failed("Serializing the SCMP error"))?;

    loop {
        let mut rx = [0u8; 200];
        let mut received = udp_socket.recv_from(&mut rx).map_err(failed("Receive"))?;

        // The SCMP error goes back over the path of the packet
        received.path.reverse().map_err(failed("Reversing the path"))?;
        scmp_socket.send_to_via(&scmp_data, received.addr, received.ia, &received.path).map_err(failed("Send"))?;

        println!("Replied with SCMP error");
    }
}

/// Run with `--server` to answer packets with SCMP errors, then without it in another terminal to catch one.
fn run(server: bool) -> Result<(), String> {
    println!("\nHello SCION on Linux\n");

    let topology = Topology::from_file(topology_path()).map_err(failed("Topology init"))?;
    // The server runs in the local AS
    let server_ia = topology.local_ia();
    let network = Network::from(topology);
    let server_addr: SocketAddr = SERVER_ADDR.parse().unwrap();

    if server {
        reply_with_scmp_errors(&network, server_addr)
    } else {
        catch_scmp_error(&network, server_addr, server_ia)
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let server = args.len() == 2 && args[1] == "--server";
    if args.len() > 2 || (args.len() == 2 && !server) {
        println!("Usage: {} [--server]", args[0]);
        return ExitCode::FAILURE;
    }

    match run(server) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("ERROR: {message}");
            ExitCode::FAILURE
        }
    }
}
