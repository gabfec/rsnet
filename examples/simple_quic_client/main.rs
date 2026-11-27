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
//! helloquic server of scion-apps (`scripts/run-quic-server.sh`), which answers "gotcha: <message>". The client is in
//! `client.rs`, which the ESP32 firmware shares.
//!
//! Run with `cargo run --features quic --example simple_quic_client -- [-t topology.json] [-c ca.pem]
//! [-s server_name] [-d]`. Needs a running local SCION network, see `examples/README.md`.

mod client;

use std::process::ExitCode;

use scion::quic::Config;

use client::{ALPN, simple_quic_client};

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

fn main() -> ExitCode {
    let mut args = std::env::args();
    let program = args.next().unwrap_or_else(|| "simple_quic_client".to_string());
    let Some(options) = Options::parse(args) else {
        eprintln!("Usage: {program} [-t topology.json] [-c ca.pem] [-s server_name] [-d]");
        return ExitCode::FAILURE;
    };

    let config = Config {
        alpn: ALPN,
        server_name: options.server_name.as_deref(),
        ca_pem: options.ca_pem.as_deref(),
        local_addr: None,
        policy: None,
        debug: options.debug,
    };

    match simple_quic_client(&options.topology_path, config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            println!("{message}");
            ExitCode::FAILURE
        }
    }
}
