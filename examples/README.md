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

- `endhost_api`: Shows how to use the
  [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html) of the local AS instead of a
  topology file: fetches the paths to an AS, e.g.
  `cargo run --example endhost_api -- https://endhost.example.org 2-ff00:0:222`, or
  `cargo run --example endhost_api -- --ca ca.pem https://192.0.2.1:8443 2-ff00:0:222` with the CA of a private PKI.
  Requires an AS that offers the endhost API.

- `choose_path`: Shows how to send a packet over a specific path in the network. Requires a running
  `scripts/run-testserver.sh`.

- `server`: Shows how to implement a simple server that receives incoming packets. Run `scripts/run-testclient.sh` to
  receive a packet.

- `simple_quic_client`: Shows how to use the QUIC library (`scion::quic`, see [docs/quic.md](../docs/quic.md)): sends
  a message on a QUIC stream and prints the answer. Requires the cargo feature `quic`
  (`cargo run --features quic --example simple_quic_client -- [-t topology.json] [-c ca.pem] [-s server_name] [-d]`)
  and a running `scripts/run-quic-server.sh`. The client itself is in `simple_quic_client/client.rs`, which the ESP32
  firmware runs too (see [esp32/README.md](../esp32/README.md)).

- `scmp_error`: Shows how to catch and decode SCMP errors when sending packets. Run
  `cargo run --example scmp_error -- --server` in one terminal, which answers every packet with an SCMP error, and
  then `cargo run --example scmp_error` in another.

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

The C API (`include/scion/`) is shown by the command line tools in `cmd/` and the end-to-end tests in `tests/e2e/`.
