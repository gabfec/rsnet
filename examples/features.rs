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

//! Showcases some additional features of the socket: sending without binding, the states of a socket and socket
//! options.
//!
//! Run with `cargo run --example features`. Needs a running local SCION network and `scripts/run-testserver.sh`, see
//! `examples/README.md`.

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

/// Describes a failed operation of the example.
fn failed(what: &'static str) -> impl FnOnce(Error) -> String {
    move |e| format!("{what} failed: (code {}, '{e}')", e.code())
}

fn run() -> Result<(), String> {
    let topology = Topology::from_file(topology_path()).map_err(failed("Topology init"))?;
    let network = Network::from(topology);

    let dst_addr: SocketAddr = DST_ADDR.parse().unwrap();

    let mut socket = Socket::new(&network).map_err(failed("Socket::new"))?;

    let msg = b"Hello!";

    // Unbound, non-connected socket: sending binds it
    socket.send_to(msg, dst_addr, DST_IA).map_err(failed("Socket::send_to"))?;

    // A socket that is not connected has no destination to send to
    match socket.send(msg) {
        Err(Error::NotConnected) => {}
        Err(e) => return Err(format!("Socket::send should have failed, but got: (code {}, '{e}')", e.code())),
        Ok(sent) => return Err(format!("Socket::send should have failed, but sent {sent} bytes")),
    }

    // Bound, connected socket
    socket.connect(dst_addr, DST_IA).map_err(failed("Socket::connect"))?;
    socket.send(msg).map_err(failed("Socket::send"))?;

    // ### Socket options ###
    // The options of the underlying system socket, here SO_ERROR and SO_BROADCAST
    socket.take_error().map_err(failed("Socket::take_error"))?;

    socket.set_broadcast(true).map_err(failed("Socket::set_broadcast"))?;
    if !socket.broadcast().map_err(failed("Socket::broadcast"))? {
        return Err("socket option value not correct".to_string());
    }

    println!("\nDone.");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("{message}");
            ExitCode::FAILURE
        }
    }
}
