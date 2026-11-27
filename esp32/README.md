# Running the Example on ESP32

The example in `main/main.c` is the one of csnet. The library is the Rust library: the component `components/scion`
builds it with cargo for the chip, and links it into the firmware. Other ESP-IDF projects use it like csnet's, with
`set(EXTRA_COMPONENT_DIRS <rsnet>/esp32/components)`. The setup of the network, the topology, the
firewall and the Wi-Fi is the one of the
[csnet ESP32 example](https://github.com/scionproto-contrib/csnet/blob/main/esp32/README.md).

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

## Building

```bash
idf.py set-target esp32c6   # or esp32s3, ...
idf.py build
```

The library is built for the Rust target that belongs to the chip, see `components/scion/CMakeLists.txt`. Flashing and monitoring
work as described in the csnet README.

## Differences to csnet

- The library does not have the bootstrapper (DNS and HTTP are not available), like the C library on the ESP32. Use a
  topology file, as the example does.
- The timestamps are always taken in user space, like on every platform except Linux.
- The Rust standard library needs more stack: `sdkconfig.defaults` sets it for the main task and for threads.
- The Rust standard library wakes up its event loop with an `eventfd`, which the example registers with
  `esp_vfs_eventfd_register()` before using the library. Do the same in your own program.

## Running the QUIC Example

As in csnet: enable `SCION QUIC` → `Build the QUIC library (scion_quic) and run the QUIC client example`
(`CONFIG_CSNET_QUIC`) in `idf.py menuconfig`, and start `scripts/run-quic-server.sh`. The component `scion` then
builds the Rust library with its feature `quic` (quinn-proto and rustls, with the RustCrypto crates; the mbedTLS of the
ESP-IDF is not used). `components/scion_quic` only exists so that projects can require it as they do with csnet.

## Status

The firmware builds and links with ESP-IDF v6.1 (it has not been run on a chip). App image sizes of the example:

| | QUIC off | QUIC on |
|---|---|---|
| ESP32-C6 (RISC-V) | 2,336,960 B | 3,114,816 B |
| ESP32-S3 (Xtensa) | 2,449,584 B | 3,326,560 B |

The images no longer fit the 2 MB app partition of csnet: the verification of the PKI adds the elliptic curves P-256,
P-384 and P-521 of RustCrypto (P-521 alone about 250 KB), and QUIC adds quinn-proto and rustls. `partitions.csv` gives
the app the rest of the 4 MB flash (0x3E0000). On Xtensa, rustls is compiled with several codegen units, as the Xtensa
backend of the Rust toolchain of Espressif fails on it otherwise (see `components/scion/CMakeLists.txt`).
