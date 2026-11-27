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

//! A simple echo server: receives packets and sends each one back on the reversed path it came on. The server needs
//! no topology: it answers on the path of the packet.
//!
//! Run with `cargo run --example server`, then `scripts/run-testclient.sh` to send it a packet. Needs a running local
//! SCION network, see `examples/README.md`.

use std::net::SocketAddr;
use std::process::ExitCode;

use scion::api::{AddrFamily, Error, Path, Socket};

const LISTEN_ADDR: &str = "0.0.0.0:31001";

/// Describes a failed step of the example.
fn failed(what: &'static str) -> impl FnOnce(Error) -> String {
    move |e| format!("{what} failed with error code: {} ({e})", e.code())
}

fn run() -> Result<(), String> {
    // Without a network, the socket has no paths of its own: it answers on the paths of the packets
    let mut socket = Socket::networkless(AddrFamily::Inet).map_err(failed("Socket setup"))?;
    let listen_addr: SocketAddr = LISTEN_ADDR.parse().unwrap();
    socket.bind(listen_addr).map_err(failed("Socket bind"))?;

    // The path of every packet is stored in the same path, so receiving does not allocate memory
    let mut path = Path::for_receiving();
    let mut rx = [0u8; 200];

    loop {
        let (received, sender_addr, sender_ia) = match socket.recv_from_into(&mut rx, &mut path) {
            Ok(received) => received,
            Err(e) => {
                println!("ERROR: {}", failed("Receive")(e));
                continue;
            }
        };
        let data = &rx[..received];
        println!("[Received {received} bytes]: \"{}\"", String::from_utf8_lossy(data));

        if let Err(e) = path.reverse() {
            println!("ERROR: {}", failed("Reversing the path")(e));
            continue;
        }

        match socket.send_to_via(data, sender_addr, sender_ia, &path) {
            Ok(sent) => println!("[Sent {sent} bytes]: \"{}\"", String::from_utf8_lossy(data)),
            Err(e) => println!("ERROR: {}", failed("Send")(e)),
        }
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
