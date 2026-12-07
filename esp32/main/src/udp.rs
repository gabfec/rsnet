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

//! The UDP example: sends a packet to the test server (`scripts/run-testserver.sh`) and receives the answer, first over
//! the path chosen by the socket, then over a path chosen by the example. It is not run with the feature `quic`.
#![cfg_attr(feature = "quic", allow(dead_code))]

use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use scion::api::{Error, FETCH_OPT_DEBUG, Ia, Network, Path, Socket, Topology, fetch_paths_with_options};

use crate::{idf, led};

const DST_ADDR: &str = "[fd00:f00d:cafe::7f00:55]:31000";
const DST_IA: Ia = Ia::new(2, 0xff00_0000_0222); // 2-ff00:0:222

/// A failed step of the UDP example.
struct Failure {
    message: String,
    /// Whether the LED turns red
    red: bool,
}

/// Describes a failed step of the UDP example.
fn failed(what: &'static str, red: bool) -> impl FnOnce(Error) -> Failure {
    move |e| Failure { message: format!("ERROR: {what} with error code: {}", e.code()), red }
}

/// The path to use for the second packet: one with 8 hops and an MTU of 1400 bytes.
fn select_path(path: &Path) -> bool {
    path.num_hops() == 8 && path.metadata.as_ref().is_some_and(|metadata| metadata.mtu == 1400)
}

/// The UDP example: sends a packet to the test server and receives the answer, first over the path chosen by the
/// socket, then over a path chosen by the example.
fn udp_example() -> Result<(), Failure> {
    let src_ip = idf::station_ipv4();

    // The topology comes from the endhost API if the csnet example menu enables it, or else from the topology file.
    // Only the function that is called refers to its API, so the firmware contains only one.
    #[cfg(feature = "endhost-api")]
    let topology = Topology::from_endhost_api_with_ca(
        &idf::endhost_api_url(),
        None,
        idf::endhost_api_ca_file().as_deref().map(std::path::Path::new),
    );
    #[cfg(not(feature = "endhost-api"))]
    let topology = Topology::from_file(crate::TOPOLOGY_PATH);
    let topology = Arc::new(topology.map_err(failed("Topology init failed", false))?);
    let network = Network::new(topology.clone());

    let dst_addr: SocketAddr = DST_ADDR.parse().unwrap();

    let mut socket = Socket::new(&network).map_err(failed("Socket setup failed", true))?;
    socket.set_debug(true);
    socket.set_read_timeout(Some(Duration::from_secs(1))).map_err(|e| Failure {
        message: format!("ERROR: Setting SO_RCVTIMEO failed: {}", e.code()),
        red: false,
    })?;

    socket.bind(SocketAddrV4::new(src_ip, 0).into()).map_err(failed("Socket bind failed", false))?;
    socket.connect(dst_addr, DST_IA).map_err(failed("Socket connect failed", false))?;
    socket.local_addr().and_then(|_| socket.local_ia()).map_err(failed("Socket getname failed", false))?;

    print!("\n\n");

    // ### Showpaths ###
    let paths = fetch_paths_with_options(&network, DST_IA, FETCH_OPT_DEBUG)
        .map_err(failed("Failed to fetch paths", false))?;

    println!("\nPath lookup from {} to {}", topology.local_ia(), DST_IA);
    print!("{paths}");

    // ### Send and Receive ###
    let tx = "Hello, SCION!";
    let sent = socket.send(tx.as_bytes()).map_err(failed("Send failed", true))?;
    println!("[Sent {sent} bytes]: \"{tx}\"");

    thread::sleep(Duration::from_millis(200));

    let mut rx = [0u8; 200];
    socket.recv(&mut rx).map_err(failed("Receive failed", true))?;

    // ### Set Path (and resend UDP) ###
    let path = paths
        .find(select_path)
        .ok_or_else(|| Failure { message: "ERROR: Failed to find path meeting criteria".to_string(), red: false })?;

    let tx = "Hello, Scion! (using sendto with a specific path)";
    println!("\nUsing Path:");
    println!("{path}");
    let sent = socket.send_to_via(tx.as_bytes(), dst_addr, DST_IA, path).map_err(failed("Send failed", true))?;
    println!("[Sent {sent} bytes]: \"{tx}\"");

    thread::sleep(Duration::from_millis(200));

    socket.recv(&mut rx).map_err(failed("Receive failed", true))?;

    println!("Done.");
    Ok(())
}

/// The task of the UDP example.
pub fn example_task() {
    match udp_example() {
        Ok(()) => led(0, 1, 0),
        Err(failure) => {
            println!("{}", failure.message);
            if failure.red {
                led(1, 0, 0);
            }
        }
    }
}

