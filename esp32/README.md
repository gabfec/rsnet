# Running the Example on ESP32

The example is the one of csnet, written in Rust: `main/` is a cargo crate (`Cargo.toml`, `src/`) whose static
library has `app_main()` and uses the Rust API of rsnet (`scion::api`, `scion::quic`). The setup of the network, the
topology, the firewall and the Wi-Fi is the one of the
[csnet ESP32 example](https://github.com/scionproto-contrib/csnet/blob/main/esp32/README.md).

## Structure

- `components/scion` is the library for ESP-IDF projects, like csnet's: other projects use it with
  `set(EXTRA_COMPONENT_DIRS <rsnet>/esp32/components)` and the C API of `include/scion/`. Its `project_include.cmake`
  has `scion_rust_library()`, which builds a Rust crate with cargo for the chip; the component builds rsnet with it
  into `libscion.a`.
- `main/` is the application. `src/lib.rs` has `app_main()`, the UDP example and the task of the QUIC example, whose
  client is the one of the Rust example (`examples/simple_quic_client/client.rs`, included with `#[path]`). The
  component builds the crate with `scion_rust_library()`. As a firmware can contain the Rust standard library only
  once, the static library of the crate contains rsnet, and the project's `CMakeLists.txt` sets the build property
  `SCION_RUST_APP`, so that `components/scion` does not link its own `libscion.a`. Do the same in your own Rust
  application.
- ESP-IDF is called through `extern "C"` declarations in `main/src/idf.rs`, written by hand from the headers of ESP-IDF
  v6.1 for the few functions and plain structs used (no `esp-idf-sys`). The two calls whose configuration ESP-IDF
  fills with C macros, the LED strip (`led_strip_config_t` and `led_strip_rmt_config_t` differ between the versions
  2.5 and 3.1 of the managed component and have bit fields) and SNTP (`ESP_NETIF_SNTP_DEFAULT_CONFIG`, whose struct
  depends on the configuration), are in the small C file `main/idf.c`, one function per call.

## Requirements

- The [ESP-IDF toolchain](https://docs.espressif.com/projects/esp-idf/en/stable/esp32/get-started/linux-macos-setup.html)
  (tested with v6.1).
- Rust with the `rust-src` component: `rustup component add rust-src`. The standard library of Rust is built for
  the chip, because there is no precompiled one (`-Zbuild-std`).
- For the chips with an Xtensa core (ESP32, ESP32-S2, ESP32-S3) the Rust toolchain of Espressif, because the Rust
  compiler does not have the Xtensa backend: install it with [espup](https://github.com/esp-rs/espup) (`espup install`)
  (`espup install --targets esp32s3`). The build selects it with `cargo +esp`. Do not load the environment file
  of espup in the shell of the ESP-IDF: it puts another version of the C compiler first in the path, which the
  ESP-IDF refuses.
- The chips with a RISC-V core (ESP32-C2, C3, C5, C6, H2, P4) need only the standard Rust toolchain.

## The API of the Control Plane

The example uses the control service with the topology file of the SPIFFS partition. To use the endhost API instead,
enable it in `idf.py menuconfig` under csnet example and set its URL (`CONFIG_CSNET_ENDHOST_API`, which builds the crate
with its feature `endhost-api`). The firmware then contains only the endhost API. The QUIC example reads the topology
file. An https URL verifies the endhost API with the CA certificates of the PEM file `CONFIG_CSNET_ENDHOST_API_CA_FILE`
(for example on the SPIFFS partition): unlike csnet, which uses the certificate bundle of ESP-IDF with mbedTLS, rsnet
uses rustls, which cannot read that bundle, so the CA certificates of the system are not supported on the ESP32
(`NOT_SUPPORTED`). The example synchronizes the time with SNTP first, as rustls checks the validity of the certificates.

## Building

```bash
idf.py set-target esp32c6   # or esp32s3, ...
idf.py build
```

The application and the library are built for the Rust target that belongs to the chip, see
`components/scion/project_include.cmake`. Flashing and monitoring work as described in the csnet README.

## Differences to csnet

- The library does not have the bootstrapper (DNS and HTTP are not available), like the C library on the ESP32. Use a
  topology file, as the example does.
- The timestamps are always taken in user space, like on every platform except Linux.
- The Rust standard library needs more stack: `sdkconfig.defaults` sets it for the main task and for threads.
- The Rust standard library wakes up its event loop with an `eventfd`, which the example registers with
  `esp_vfs_eventfd_register()` before using the library. Do the same in your own program.
- The tasks of the examples are threads of the Rust standard library (FreeRTOS tasks created through pthreads, with
  the same stack size and priority as before), not tasks created with `xTaskCreate()`.

## Running the QUIC Example

As in csnet: enable `SCION QUIC` → `Build the QUIC library (scion_quic) and run the QUIC client example`
(`CONFIG_CSNET_QUIC`) in `idf.py menuconfig`, and start `scripts/run-quic-server.sh`. The application is then built
with its feature `quic` (and `quic-debug` for `CONFIG_CSNET_QUIC_DEBUG`), which builds rsnet with its feature `quic`
(quinn-proto and rustls, with the RustCrypto crates; the mbedTLS of the ESP-IDF is not used). `components/scion_quic`
only exists so that projects can require it as they do with csnet.

## Status

The firmware builds and links with ESP-IDF v6.1 (it has not been run on a chip). App image sizes of the example:

| | QUIC off | QUIC on |
|---|---|---|
| ESP32-C6 (RISC-V) | 2,170,816 B | 2,887,792 B |
| ESP32-S3 (Xtensa) | 2,288,800 B | 3,336,592 B |

The images no longer fit the 2 MB app partition of csnet: the verification of the PKI adds the elliptic curves P-256,
P-384 and P-521 of RustCrypto (P-521 alone about 250 KB), and QUIC adds quinn-proto and rustls. `partitions.csv` gives
the app the rest of the 4 MB flash (0x3E0000). On Xtensa, rustls is compiled with several codegen units, as the Xtensa
backend of the Rust toolchain of Espressif fails on it otherwise (see `components/scion/project_include.cmake`), and
the application with QUIC is built without LTO across crates, as the backend fails on rustls in its LTO as well (see
`main/CMakeLists.txt`).
