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

//! A QUIC client over SCION with the QUIC library (`scion::quic`, the cargo feature `quic`): sends a message on a
//! bidirectional stream, finishes the stream and prints the answer of the server. By default it talks to the
//! helloquic server of scion-apps (`scripts/run-quic-server.sh`), which answers "gotcha: <message>".
//!
//! Run with `cargo run --features quic --example simple_quic_client -- [-t topology.json] [-c ca.pem]
//! [-s server_name] [-d]`. Needs a running local SCION network, see `examples/README.md`.

use std::net::SocketAddr;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use scion::api::{Error, Ia, Network, Topology};
use scion::quic::{Config, Connection};

const REMOTE_IA: Ia = Ia::new(2, 0xff00_0000_0222); // 2-ff00:0:222
const REMOTE_ADDR: &str = "[fd00:f00d:cafe::7f00:55]:31003";
const ALPN: &[u8] = b"hello-quic";
const MESSAGE: &str = "Hello QUIC";
const TIMEOUT: Duration = Duration::from_secs(10);

/// The topology of the local AS: `topology/topology.json`, or the default topology of the repository if there is none.
fn default_topology_path() -> &'static str {
    let custom = concat!(env!("CARGO_MANIFEST_DIR"), "/topology/topology.json");
    if std::path::Path::new(custom).exists() {
        custom
    } else {
        concat!(env!("CARGO_MANIFEST_DIR"), "/topology/topology.default.json")
    }
}

/// The command line options.
struct Options {
    /// The topology.json of the local AS (`-t`)
    topology_path: String,
    /// Verify the server with these CA certificates in PEM format (`-c`)
    ca_pem: Option<Vec<u8>>,
    /// The server name (SNI), checked against the certificate with `-c` (`-s`)
    server_name: Option<String>,
    /// Print the QUIC packet log (`-d`)
    debug: bool,
}

impl Options {
    /// Parses the options. Returns `None` if they are invalid.
    fn parse(mut args: impl Iterator<Item = String>) -> Option<Options> {
        let mut options =
            Options { topology_path: default_topology_path().to_string(), ca_pem: None, server_name: None, debug: false };
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-t" => options.topology_path = args.next()?,
                "-c" => {
                    let path = args.next()?;
                    match std::fs::read(&path) {
                        Ok(pem) => options.ca_pem = Some(pem),
                        Err(_) => {
                            eprintln!("could not read {path}");
                            std::process::exit(1);
                        }
                    }
                }
                "-s" => options.server_name = Some(args.next()?),
                "-d" => options.debug = true,
                _ => return None,
            }
        }
        Some(options)
    }
}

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

/// Connects to the server, sends the message, finishes the stream and prints the answer.
fn run(options: Options) -> Result<(), String> {
    let topology = Topology::from_file(&options.topology_path).map_err(failed("could not create network"))?;
    let network = Network::from(topology);

    let remote_addr: SocketAddr = REMOTE_ADDR.parse().unwrap();
    let config = Config {
        alpn: ALPN,
        server_name: options.server_name.as_deref(),
        ca_pem: options.ca_pem.as_deref(),
        local_addr: None,
        policy: None,
        debug: options.debug,
    };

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

fn main() -> ExitCode {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "simple_quic_client".to_string());
    let Some(options) = Options::parse(args) else {
        eprintln!("Usage: {program} [-t topology.json] [-c ca.pem] [-s server_name] [-d]");
        return ExitCode::FAILURE;
    };

    match run(options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("{message}");
            ExitCode::FAILURE
        }
    }
}
