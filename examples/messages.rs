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

//! Sends a packet whose data is in several buffers and receives the answer into several buffers (scatter/gather I/O).
//!
//! Run with `cargo run --example messages`. Needs a running local SCION network and `scripts/run-testserver.sh`, see
//! `examples/README.md`.

use std::borrow::Cow;
use std::io::{IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::process::ExitCode;

use scion::api::{Error, Ia, Network, Socket, Topology};

const DST_ADDR: &str = "[fd00:f00d:cafe::7f00:55]:31000";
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

/// The text in a receive buffer, which is zeroed where nothing was received.
fn text(buf: &[u8]) -> Cow<'_, str> {
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..len])
}

fn run() -> Result<(), String> {
    println!("\nHello SCION on Linux\n");

    let topology = Topology::from_file(topology_path()).map_err(failed("Topology init"))?;
    let network = Network::from(topology);

    let dst_addr: SocketAddr = DST_ADDR.parse().unwrap();

    let mut socket = Socket::new(&network).map_err(failed("Socket setup"))?;
    socket.connect(dst_addr, DST_IA).map_err(failed("Socket connect"))?;

    // ### Send and Receive ###
    // The two chunks are sent as one packet
    let chunk_1 = "Hello, Scion! (from Linux) ";
    let chunk_2 = "Please remember that...";
    let data = [IoSlice::new(chunk_1.as_bytes()), IoSlice::new(chunk_2.as_bytes())];
    let sent = socket.send_vectored(&data).map_err(failed("Send"))?;
    println!("[Sent {sent} bytes]: '{chunk_1}', '{chunk_2}'");

    // The answer fills the buffers one after the other
    let mut rcv_chunk_1 = [0u8; 13];
    let mut rcv_chunk_2 = [0u8; 20];
    let mut rcv_chunk_3 = [0u8; 99];
    let mut bufs = [
        IoSliceMut::new(&mut rcv_chunk_1),
        IoSliceMut::new(&mut rcv_chunk_2),
        IoSliceMut::new(&mut rcv_chunk_3),
    ];
    let received = socket.recv_vectored(&mut bufs).map_err(failed("Receive"))?;
    println!(
        "[Received {received} bytes]: '{}', '{}', '{}'",
        text(&rcv_chunk_1),
        text(&rcv_chunk_2),
        text(&rcv_chunk_3)
    );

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
