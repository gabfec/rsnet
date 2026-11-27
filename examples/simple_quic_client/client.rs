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

//! The QUIC client of the example `simple_quic_client`: sends a message on a bidirectional stream, finishes the stream
//! and prints the answer of the server. By default it talks to the helloquic server of scion-apps
//! (`scripts/run-quic-server.sh`), which answers "gotcha: <message>".
//!
//! It runs on Linux (`main.rs`) and on the ESP32 (`esp32/main/src/lib.rs` includes this file).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use scion::api::{Error, Ia, Network, Topology};
use scion::quic::{Config, Connection};

const REMOTE_IA: Ia = Ia::new(2, 0xff00_0000_0222); // 2-ff00:0:222
const REMOTE_ADDR: &str = "[fd00:f00d:cafe::7f00:55]:31003";
/// The application protocol of the helloquic server.
pub const ALPN: &[u8] = b"hello-quic";
const MESSAGE: &str = "Hello QUIC";
const TIMEOUT: Duration = Duration::from_secs(10);

/// Describes a failed step of the example.
fn failed(what: &'static str) -> impl FnOnce(Error) -> String {
    move |e| format!("{what} (code: {})", e.code())
}

/// Reads the answer of the server until it finishes the stream.
fn read_answer(conn: &mut Connection, start: Instant) -> Result<String, String> {
    let mut buf = [0u8; 511];
    let mut len = 0;
    let mut established = false;

    loop {
        match conn.wait(100) {
            Ok(()) | Err(Error::QuicClosed) => {}
            Err(e) => return Err(failed("wait: connection failed")(e)),
        }

        if !established && conn.is_established() {
            established = true;
            println!("QUIC handshake done ({} ms), sent \"{MESSAGE}\"", start.elapsed().as_millis());
        }

        match conn.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(_) if len == buf.len() => break,
            Err(Error::WouldBlock) => {
                if start.elapsed() > TIMEOUT {
                    return Err(format!("ERROR: no answer after {} ms", TIMEOUT.as_millis()));
                }
            }
            Err(e) => return Err(failed("read: could not read")(e)),
        }
    }

    Ok(String::from_utf8_lossy(&buf[..len]).into_owned())
}

/// Connects to the server with the topology of the local AS in `topology_path`, sends the message, finishes the
/// stream and prints the answer. `config` is used as given (its `alpn` should be [`ALPN`]). Returns the message of
/// the failed step if the server did not answer.
pub fn simple_quic_client(topology_path: &str, config: Config<'_>) -> Result<(), String> {
    let topology = Topology::from_file(topology_path).map_err(failed("could not create network"))?;
    let network = Network::from(topology);

    let remote_addr: SocketAddr = REMOTE_ADDR.parse().unwrap();

    // Opens a SCION socket, connects it and starts the QUIC handshake (the connection owns the socket)
    let start = Instant::now();
    let mut conn = Connection::connect(&network, remote_addr, REMOTE_IA, config).map_err(failed("could not connect"))?;

    // The message is queued and sent as soon as the handshake is done, then the stream is finished.
    let result = conn
        .write(MESSAGE.as_bytes())
        .map_err(failed("write: could not write"))
        .and_then(|_| conn.shutdown().map_err(failed("shutdown: could not finish the stream")))
        .and_then(|()| read_answer(&mut conn, start));
    conn.close();

    let answer = result?;
    println!("received \"{answer}\" ({} ms)", start.elapsed().as_millis());
    Ok(())
}
