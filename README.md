# rsnet

rsnet is a Rust implementation of [csnet](../csnet), the C application programming library for communicating over a
[SCION](https://docs.scion.org/en/latest/overview.html) network. It offers two APIs:

- **The csnet C API, unchanged.** The headers in `include/scion/` are the csnet headers, and the library is built as
  `libscion.a` (and `libscion.so`), so applications written in C link against it exactly as against csnet. The
  command line tools (`cmd/`) and the end-to-end tests (`tests/e2e/`) are the csnet C programs, unmodified.
- **A Rust API** (`scion::api`) for applications written in Rust, with a BSD-socket-like `Socket`, path selection
  policies and selectors, SCMP error handling and packet timestamps, and a QUIC client (`scion::quic`). The examples
  (`examples/`) are the csnet examples written in Rust against this API, see [examples/README.md](./examples/README.md).

The library itself, including its unit tests, is written in Rust. See [DESIGN.md](./DESIGN.md) for how the code is
organized and how it relates to csnet.

### Feature Summary

Same as csnet:

- Linux, MacOS and ESP32 support
- UDP over SCION
- QUIC over SCION (optional, `BUILD_QUIC` / the cargo feature `quic`, also on the ESP32), see [docs/quic.md](./docs/quic.md)
- Verification of the path segments with the TRCs of the control-plane PKI (`scion_network_load_trcs()`)
- SCMP (ICMP for SCION)
- Explicit SCION path selection
- Path selection policies
- Automatic DNS-based end-host bootstrapping
- SCION ping and traceroute tools

## Requirements

- a Rust toolchain (edition 2024, Rust 1.85 or newer), see <https://rustup.rs>
- for the CMake build (the library for C programs, the command line tools and the e2e tests): CMake 3.22 or newer
  and a C compiler

Unlike csnet, the library has no native dependencies to fetch and build (HTTP/2, protobuf, DNS, the X.509 and CMS
parsing of the PKI, QUIC and TLS are Rust crates or Rust code, see `Cargo.toml`). Only the C tests of the QUIC library
build dependencies of their own: their test server is the one of csnet, with ngtcp2, picotls and mbedTLS.

## Building

### As a Rust crate

```bash
cargo build --release     # target/release/libscion.a, libscion.so and the rlib
cargo build --release --features quic   # with the QUIC library of scion/scion_quic.h
cargo test                # the unit tests
cargo build --examples    # the examples, see examples/README.md
cargo run --example udp   # run one of them
```

### With CMake (library, command line tools)

```bash
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_LIB=ON -DBUILD_CMD=ON -DBUILD_TESTS=OFF -B build-release
cmake --build build-release
```

The options are the ones of csnet (`BUILD_LIB`, `BUILD_CMD`, `BUILD_TESTS`, `BUILD_QUIC`), without `BUILD_DOCS` and
`SCION_QUIC_TLS`, without `BUILD_EXAMPLES` (the examples are Rust programs that cargo builds) and without
`BUILD_BENCHMARKS` (the benchmarks are cargo benches, see below).
CMake calls `cargo build` and exposes the result as the imported target `scion`, so that
`target_link_libraries(my_app PRIVATE scion)` works as it does for csnet. With `BUILD_QUIC`, the library is built
with the feature `quic` and the target `scion_quic` links it: one static library can hold the Rust standard library
only once, so `scion_quic` is part of `libscion.a` instead of a library of its own.

To install the library and the headers:

```bash
cmake --install build-release --prefix "your installation directory"
```

The installation produces `lib/libscion.a` and the headers in `include/scion`. A C application links `libscion.a`
together with the system libraries that Rust's standard library needs: `-lpthread -ldl -lm -lresolv`.

### The API of the Control Plane

The function that creates the topology of the local AS chooses the API of the control plane that the library uses:

- `scion_topology_from_file()` (`Topology::from_file` in Rust) uses the control service of the AS, with a topology
  file of the AS that `scion_bootstrap()` can fetch.
- `scion_topology_from_endhost_api()` (`Topology::from_endhost_api` in Rust) uses the
  [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html), which tells the library the
  routers of the AS, with its URL, `https://<host>[:<port>]` or `http://<host>[:<port>]`. Over https, the library
  verifies the certificate of the endhost API with the CA certificates of the system (`SSL_CERT_FILE`, or the CA bundle
  of the system), or with those of a PEM file with `scion_topology_from_endhost_api_with_ca()`
  (`Topology::from_endhost_api_with_ca`), which the ESP32 needs. Plain http does not authenticate the endhost API,
  which must then be reached over a trusted network, such as the loopback interface of the host.

Only these functions refer to the code of their API, so a statically linked application contains only the APIs that it
uses: an application with only the endhost API does not contain the HTTP/2 client of the control service, and one with
only the topology file does not contain the endhost API and its TLS.

TLS is rustls with a crypto provider of RustCrypto crates (the cargo feature `https`, on by default), see
`src/crypto.rs`. It verifies ECDSA (P-256 and P-384) and RSA (PKCS #1 v1.5 and PSS, keys of 2048 to 8192 bits)
certificates and handshake signatures. Its cipher suites are AES-128-GCM and ChaCha20-Poly1305 of TLS 1.3, and those
of ECDHE-ECDSA and ECDHE-RSA of TLS 1.2, with the key exchange secp256r1 (no AES-256 or X25519, unlike csnet with
mbedTLS).

## Local SCION Network Setup

Same as for csnet (Go 1.23 or newer is required): run `scripts/setup-network.sh` once, then start the network with
`sudo scripts/run-testnet.sh`. Press `Ctrl+C` to shut it down.

## Running the Tests

The unit tests are Rust tests:

```bash
cargo test
cargo test --features quic   # also the tests of the QUIC crypto
```

With `-DBUILD_QUIC=ON`, CTest also runs the QUIC tests of csnet (`tests/unit/quic`, in C) against the Rust QUIC client
(label `unit`). Their server is the test server of csnet, built with ngtcp2, picotls and mbedTLS, which are downloaded.

The end-to-end tests (C programs against the local SCION network, see above) run with CTest. Make sure no local SCION
network is running:

```bash
cmake -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTS=ON -B build-debug
cmake --build build-debug
sudo ctest --extra-verbose --output-on-failure --test-dir build-debug            # everything
sudo ctest --extra-verbose --output-on-failure -L unit --test-dir build-debug    # only the unit tests
sudo ctest --extra-verbose --output-on-failure -L e2e --test-dir build-debug     # only the e2e tests
```

### Running the Benchmarks

The benchmarks are the ones of csnet (`benchmarks/bench_socket.cc`), written with
[criterion](https://github.com/bheisler/criterion.rs) as cargo benches against the Rust API (`benches/socket.rs`):
`scion_send_recv` and `udp_send_recv` send and receive packets of 64, 512 and 1400 bytes over loopback, the second
with plain UDP sockets. They need no SCION network:

```bash
cargo bench                        # all of them, in the release profile
cargo bench -- scion_send_recv     # those whose name matches a regular expression
taskset -c 3 cargo bench           # pinned to one core, for steadier results
```

criterion compares each run with the previous one and writes reports to `target/criterion`.

## Differences to csnet

- ESP32: see [esp32/README.md](./esp32/README.md).
- Benchmarks: criterion (`cargo bench`) instead of Google Benchmark, see above.
- QUIC: the client is quinn-proto with rustls instead of ngtcp2 with picotls or quictls, see [docs/quic.md](./docs/quic.md).
- PKI: the certificates and TRCs are parsed by the library (a small DER reader) and verified with the RustCrypto
  crates instead of mbedTLS. The rules of the PKI are the ones of csnet.
- Memory is managed by Rust. The C API is unchanged, so objects handed to C (topologies, networks, sockets, paths,
  path collections) still have to be released with the corresponding `scion_*_free` / `scion_close` function.
- The `scion_list` and `scion_map` utilities are internal to csnet and have no counterpart: the library uses `Vec` and
  `HashMap`.
