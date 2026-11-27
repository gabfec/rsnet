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

//! Gets the timestamps of a sent and a received packet: the program sends a packet to itself and prints when it left
//! and when it arrived.
//!
//! Run with `cargo run --example timestamps [interface]`. With the name of a network interface, for example `eth0`,
//! and the privilege to administer the network, it tries hardware timestamps. Needs a running local SCION network,
//! see `examples/README.md`.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::Duration;

use scion::api::{Error, Network, Socket, Timestamp, TimestampLevel, Topology, set_hwtimestamping};

const ADDR: &str = "127.0.0.100:31000";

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

fn level_name(level: TimestampLevel) -> &'static str {
    match level {
        TimestampLevel::User => "user space",
        TimestampLevel::Kernel => "kernel",
        TimestampLevel::Hardware => "hardware",
    }
}

fn print_timestamp(name: &str, timestamp: &Timestamp) {
    println!(
        "{name} timestamp: {}.{:09} s ({})",
        timestamp.time.as_secs(),
        timestamp.time.subsec_nanos(),
        level_name(timestamp.level)
    );
}

fn run() -> Result<(), String> {
    println!("\nHello SCION on Linux\n");

    let topology = Topology::from_file(topology_path()).map_err(failed("Topology init"))?;
    // The program sends a packet to itself, so no server is needed. The packet stays in the local AS.
    let ia = topology.local_ia();
    let network = Network::from(topology);

    let addr: SocketAddr = ADDR.parse().unwrap();

    let mut socket = Socket::new(&network).map_err(failed("Socket setup"))?;
    socket.bind(addr).map_err(failed("Socket bind"))?;

    // ### Timestamps ###
    // Hardware timestamps need a network card that supports them and are enabled for its interface. Run the example
    // with the name of the interface, for example "eth0", and with the privilege to administer the network.
    let mut is_hardware_enabled = false;
    if let Some(interface) = std::env::args().nth(1) {
        match set_hwtimestamping(&interface, true) {
            Ok(()) => is_hardware_enabled = true,
            Err(e) => {
                println!("WARNING: Hardware timestamping of {interface} failed with error code: {} ({e})", e.code())
            }
        }
    }

    // The kernel timestamps the packets of the socket if it is asked for, on Linux. Otherwise, the timestamps are
    // taken in user space.
    let level = if is_hardware_enabled { TimestampLevel::Hardware } else { TimestampLevel::Kernel };
    if let Err(e) = socket.set_timestamp_level(level) {
        println!("WARNING: Timestamping of the socket failed with error code: {} ({e})", e.code());
    }

    // The kernel enables the timestamps of received packets in the background when the first socket asks for them.
    // A packet that arrives right away may not have one.
    std::thread::sleep(Duration::from_millis(50));
    println!("Hardware timestamps are {}.\n", if is_hardware_enabled { "enabled" } else { "not enabled" });

    // ### Send and Receive ###
    // The kernel timestamps the sent packet on its own, so a plain send is enough. The timestamp is not part of the
    // message.
    let tx = "Hello, Scion! (from Linux)";
    let sent = socket.send_to(tx.as_bytes(), addr, ia).map_err(failed("Send"))?;
    println!("[Sent {sent} bytes]: \"{tx}\"");

    // The timestamp of a received packet comes with the packet
    let mut rx = [0u8; 200];
    let (received, rx_timestamp) = socket.recv_from_with_timestamp(&mut rx).map_err(failed("Receive"))?;
    println!("[Received {} bytes]: \"{}\"\n", received.len, String::from_utf8_lossy(&rx[..received.len]));

    // ### Get the timestamps ###
    // The kernel keeps the timestamp of the sent packet on the socket until it is read here. The best timestamp the
    // kernel provided is returned. If it provided none, the level says that the time was taken in user space.
    let tx_timestamp =
        socket.tx_timestamp(Duration::from_secs(1)).map_err(failed("Getting the transmit timestamp"))?;
    print_timestamp("Transmit", &tx_timestamp);
    print_timestamp("Receive ", &rx_timestamp);

    // Two timestamps can only be compared if they were taken with the same clock. The clock of the hardware is not
    // related to the system time, but its timestamps of the same network card can be compared with each other.
    if tx_timestamp.level == rx_timestamp.level {
        let elapsed_ns = rx_timestamp.time.as_nanos() as i128 - tx_timestamp.time.as_nanos() as i128;
        println!(
            "\nThe packet took {:.1} us ({} timestamps).",
            elapsed_ns as f64 / 1e3,
            level_name(tx_timestamp.level)
        );
    } else {
        println!("\nThe timestamps are of different clocks and cannot be compared.");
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
