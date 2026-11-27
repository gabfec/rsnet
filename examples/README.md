## Examples

This directory contains examples for using the rsnet library through its Rust API (`scion::api`) on UNIX-like systems.
They are cargo examples: run one from the repository root with

```bash
cargo run --example <name> [-- arguments]
```

As mentioned in the [main README](../README.md#requirements), running the examples **requires a running SCION
network**. The examples read the topology of the local AS from `topology/topology.json`, or from
`topology/topology.default.json` if there is none. Some examples have additional requirements documented below.

The following examples are available:

- `udp`: Shows how to send and receive a UDP packet. Requires a running `scripts/run-testserver.sh`. Takes the path
  of the topology file as an optional argument.

- `paths`: Shows how to fetch the available paths to a specific destination in the network. Run it with a directory
  of TRCs, e.g. `cargo run --example paths -- network/scion-testnet/topos/default/certs`, to verify the paths.

- `choose_path`: Shows how to send a packet over a specific path in the network. Requires a running
  `scripts/run-testserver.sh`.

- `server`: Shows how to implement a simple server that receives incoming packets. Run `scripts/run-testclient.sh` to
  receive a packet.

- `simple_quic_client`: Shows how to use the QUIC library (`scion::quic`, see [docs/quic.md](../docs/quic.md)): sends
  a message on a QUIC stream and prints the answer. Requires the cargo feature `quic`
  (`cargo run --features quic --example simple_quic_client -- [-t topology.json] [-c ca.pem] [-s server_name] [-d]`)
  and a running `scripts/run-quic-server.sh`.

- `scmp_error`: Shows how to catch and decode SCMP errors when sending packets. Requires a running
  `scmp_error_generator` example.

- `policy`: Shows how to use a custom path policy. Requires a running `scripts/run-testserver.sh`.

- `selector`: Shows how to implement a custom path selector that sends each packet over the next path and skips the
  paths that SCMP errors reported as down. Requires a running `scripts/run-testserver.sh`.

- `bootstrapper`: Shows how to use the bootstrapper. Requires you to be in a network where DNS-bootstrapping is
  configured, e.g. in the ETHZ network (via VPN for example).

- `messages`: Shows how to send and receive a packet whose data is in several buffers. Requires a running
  `scripts/run-testserver.sh`.

- `timestamps`: Shows how to get the timestamps of a sent and a received packet. Run it with the name of a network
  interface (`cargo run --example timestamps -- eth0`) to try hardware timestamps.

- `features`: Showcases some additional features of the library. Requires a running `scripts/run-testserver.sh`.

`simple_quic_client.c` and `simple_quic_client.h` are not a Linux example: they are the C QUIC client of the ESP32
firmware (`esp32/main/main.c`, see [esp32/README.md](../esp32/README.md)), which compiles them from here. On Linux, use
the Rust example `simple_quic_client`.

The C API (`include/scion/`) is shown by the command line tools in `cmd/` and the end-to-end tests in `tests/e2e/`.
