# QUIC over SCION (`scion_quic`)

SCION has no TCP. Applications that need a reliable, encrypted byte stream (MQTT, HTTP/3, file transfer, ...) use
QUIC over SCION UDP instead. `scion_quic` (`scion/scion_quic.h`, the API of csnet) provides QUIC client connections
with one bidirectional stream over the SCION sockets of the library.

```
application (e.g. MQTT)
scion_quic        src/quic: QUIC client, one bidirectional stream          scion/scion_quic.h (src/ffi/quic.rs)
  quinn-proto     QUIC, without I/O
  rustls          TLS 1.3, with a crypto provider of RustCrypto crates (src/quic/crypto.rs)
rsnet             SCION UDP sockets                                         scion/scion.h
```

The crypto provider has what a client needs: the cipher suites TLS_AES_128_GCM_SHA256 and
TLS_CHACHA20_POLY1305_SHA256 with QUIC packet and header protection, the key exchange secp256r1 and ECDSA
(P-256, P-384) for the certificates of the server. ring and aws-lc-rs, the usual providers of rustls, do not build for
the ESP32. Compared with csnet (picotls with mbedTLS): no x25519 key exchange, no AES-256-GCM and no RSA server
certificates.

## Building

The library is not built with QUIC by default:

```bash
cargo build --release --features quic
cargo run --features quic --example simple_quic_client   # the example client, see examples/simple_quic_client/
# or with CMake, for C programs (target scion_quic):
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_QUIC=ON -B build-release
cmake --build build-release
```

With CMake, `BUILD_QUIC` builds the library with the feature `quic` and creates the target `scion_quic`, which links
`scion`. The QUIC client is part of `libscion.a`: a C program that has one Rust static library can have only one.

On the ESP32, enable `SCION QUIC` → `Build the QUIC library` in `idf.py menuconfig` (`CONFIG_CSNET_QUIC`), see
[esp32/README.md](../esp32/README.md). The firmware of `esp32/` then runs the Rust example client.

Other ESP-IDF projects use the library through the components `scion` (csnet) and `scion_quic`:

```cmake
set(EXTRA_COMPONENT_DIRS <csnet>/esp32/components)  # in the project's CMakeLists.txt, before project()
```

and `CONFIG_CSNET_QUIC=y` in their `sdkconfig.defaults`, together with `CONFIG_MBEDTLS_CHACHA20_C=y` and
`CONFIG_MBEDTLS_CHACHAPOLY_C=y`.

## Usage

```c
#include <scion/scion_quic.h>

struct scion_quic_config config = {
	.alpn = "mqtt",                  // application protocol, required
	.server_name = "broker.example", // SNI, and the name the certificate must match
	.ca_pem = ca, .ca_pem_len = len, // trusted CAs (PEM); NULL: the server is NOT verified
};
struct scion_quic_conn *conn;
int ret = scion_quic_connect(&conn, network, (struct sockaddr *)&addr, addrlen, ia, &config);

scion_quic_write(conn, data, len); // queued until the handshake is done
for (;;) {
	if ((ret = scion_quic_wait(conn, 100)) != 0) break;  // or: poll scion_quic_getfd() with scion_quic_timeout(),
	ssize_t n = scion_quic_read(conn, buf, sizeof(buf)); //     then scion_quic_process()
	...                                                  // n > 0: data, 0: end of stream, SCION_ERR_WOULD_BLOCK
}
scion_quic_close(conn);
```

The library has no event loop of its own: `scion_quic_wait()` covers simple programs, and `scion_quic_getfd()`,
`scion_quic_timeout()` and `scion_quic_process()` integrate a connection into an existing loop (`poll`, libev,
FreeRTOS tasks). From Rust, the same client is `scion::quic::Connection`; see `examples/simple_quic_client/`, whose
client the ESP32 firmware (`esp32/main`) runs as well.

Design:

- One bidirectional stream per connection, opened by the client after the handshake (the mapping of MQTT over QUIC
  and similar protocols).
- QUIC packets are at most 1200 bytes, which fits any SCION path.
- Flow control windows of 64 KB (stream) and 128 KB (connection); received data is buffered until the application
  reads it, and the window is only extended then (back-pressure).
- The underlying SCION socket is connected; an optional path policy (`config.policy`) and local address
  (`config.local_addr`, e.g. the Wi-Fi address of an ESP32) can be set.

Not yet: a server side (listener), several streams, connection migration on path changes, client certificates.

## Tests

The tests of csnet (`tests/unit/quic/test_quic.c`, in C) run against the Rust client, with the test server of csnet
(ngtcp2 and picotls with mbedTLS, downloaded by CMake), so they also check that the two implementations work together:

```bash
cmake -DCMAKE_BUILD_TYPE=Release -DBUILD_QUIC=ON -DBUILD_TESTS=ON -B build-quic
cmake --build build-quic --target quic_unit_tests
ctest -L unit --test-dir build-quic
```

The crypto provider has Rust tests with the test vectors of RFC 9001: `cargo test --features quic`.
