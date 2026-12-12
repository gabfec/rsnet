# rsnet design

rsnet is a Rust port of `../csnet`. Rules:

* The **C API is unchanged**: the headers in `include/scion/*.h` are copied verbatim from csnet and the Rust library
  (`libscion.a`, crate-type staticlib/cdylib/rlib) exports exactly those symbols from `src/ffi/*`. All `#[repr(C)]`
  structs must match the headers bit for bit. The command line tools (`cmd/*.c`) and the e2e tests (`tests/e2e/*.c`)
  stay in C and are built by CMake against the Rust library.
* The examples (`examples/*.rs`) are cargo examples written against the Rust API (`scion::api`, `scion::quic`), never
  against `src/ffi`. If an example needs something the Rust API lacks, it is added to the Rust API. They show the same
  behaviour and print the same output as the C examples of csnet. The ESP32 firmware (`esp32/main`) is a Rust crate
  on the same Rust API, which shares the QUIC client of `examples/simple_quic_client/client.rs`; only the ESP-IDF
  itself is called through `extern "C"` (see `esp32/README.md`).
* The library itself is idiomatic Rust (`Result<T, Error>`, `Vec`, `HashMap`, `Arc`, traits, no `unsafe` outside of
  `src/ffi`, `src/util/sockaddr.rs`, `src/data_plane/{socket,timestamp,underlay}.rs`). `src/api` is the Rust API for Rust
  applications (thin, documented, re-exports + convenience).
* Unit tests are Rust unit tests (`#[cfg(test)] mod tests` at the bottom of the module they test, test data in
  `tests/testdata/`). Every test case of the corresponding C test in `../csnet/tests/unit/**` must be ported (keep the
  name, minus `test_` is fine to keep too). The C `list`/`map` utilities are replaced by `Vec`/`HashMap`, so their tests
  are not ported. Behaviour (error codes, edge cases) must stay identical to the C code; read the C source of your module
  carefully, including comments, they document subtle behaviour.
* Build: `cargo build`, `cargo test`. The Rust code must be warning-free (`cargo build` and `cargo test`).

## Module map (owner = who writes it)

```
src/error.rs, ia.rs, addr.rs, util/*                      foundation (done)
src/common/{hop_field,info_field,as_entry,path_segment,path_collection}.rs   foundation (done)
src/data_plane/{path,packet}.rs                           foundation (done)
src/control_plane/{topology,network,path_metadata}.rs     type definitions (done); logic added by owners below
src/control_plane/{proto,segment,path_fetch}.rs, control_service/{mod,grpc,bootstrapper,topology_file}.rs; ffi/{topology,network,bootstrap}.rs   NET
src/control_plane/{graph,policy}.rs; path_metadata collect/print; ffi/{path,policy}.rs   PATHS
src/data_plane/{udp,scmp,selector,underlay}.rs; ffi/{scmp,selector}.rs; Path/PathCollection SCMP methods   LEAF
src/data_plane/{socket,timestamp}.rs; ffi/{socket,timestamp}.rs; src/api/*; examples/*.rs   SOCKET
tests for the foundation modules                           FOUNDATION-TESTS
```

## Cross-module contracts (write exactly these signatures; add more if you need)

C handle conventions (all created with `Box::into_raw`, freed with the matching `scion_*_free`/`close`):

| C type | Rust pointee |
|---|---|
| `struct scion_path *` | `crate::data_plane::path::Path` (boxed; address stable inside a `PathCollection`, which stores `Box<Path>`) |
| `struct scion_path_collection *` | `crate::common::path_collection::PathCollection` |
| `struct scion_topology *` | `Topology` behind an `Arc`: `Arc::into_raw(arc) as *mut Topology`; `scion_topology_free` = `Arc::from_raw` + drop |
| `struct scion_network *` | `Network` (holds `Arc<Topology>`, so freeing the topology before the network is fine) |
| `struct scion_socket *` | `crate::data_plane::socket::Socket` |

`Path::ffi_cache` (`FfiCache`) is where `ffi/path.rs` stores the C-layout `struct scion_path_metadata` (built lazily
from `Path::metadata`, freed with the path) so that `scion_path_get_metadata` can return a stable pointer.

```rust
// control_plane/control_service/topology_file.rs (NET): Topology::from_file(path: &Path|&str) -> Result<Topology>   (same validation/error codes as csnet topology_file.c)
// control_plane/control_service/mod.rs (NET)
pub struct SplitSegments { pub up: Option<(Ia, Ia)>, pub core: Option<(Ia, Ia)>, pub down: Option<(Ia, Ia)> }
pub fn split_segments(src: Ia, src_is_core: bool, dst: Ia, dst_is_core: bool) -> Result<SplitSegments>;
pub fn fetch_segments(network: &Network, src: Ia, dst: Ia) -> Result<Segments>;   // control_plane::fetch_segments
// control_plane/path_fetch.rs (NET)
pub fn fetch(network: &Network, dst: Ia, opt: u32) -> Result<PathCollection>;      // = scion_path_collection_fetch
pub const FETCH_OPT_DEBUG: u32 = 1;
// control_plane/graph.rs (PATHS)
pub fn build_paths(src: Ia, dst: Ia, topology: &Topology, ups: &[PathSegment], cores: &[PathSegment], downs: &[PathSegment], opt: u32) -> Result<Vec<Path>>;
// control_plane/path_metadata.rs (PATHS): impl on PathMetadata
pub fn collect(interfaces: &[PathInterface], as_entries: &[&AsEntry], mtu: u32, expiry: i64) -> PathMetadata;
impl Display / fn print(&self) for PathMetadata (same text as scion_path_metadata_print)
// control_plane/policy.rs (PATHS)
pub trait PathPolicy: Send { fn apply(&mut self, paths: &mut PathCollection); }   // + blanket impl for FnMut(&mut PathCollection)+Send
pub struct HighestMtu; pub struct LeastHops; pub struct LowestLatency; pub struct HighestBandwidth; pub struct MinMtu(pub u32);
// data_plane/selector.rs (LEAF)
pub trait PathSelector: Send { fn select(&mut self, paths: &PathCollection, current: Option<usize>) -> Option<usize>; }  // index into `paths`
pub struct DefaultSelector;   // == scion_selector_default
// data_plane/scmp.rs (LEAF): ScmpType, ScmpError (+ info enum), ScmpEcho, ScmpTraceroute with serialize/deserialize/Display,
//   get_type/get_code/is_error/type_str/code_str; plus
impl Path { pub fn is_affected_by_scmp_error(&self, e: &ScmpError) -> bool }
impl PathCollection { pub fn mark_down(&mut self, e: &ScmpError) }          // down_since = monotonic ns + 1, only if not already down
pub type ScmpErrorHandler = Box<dyn FnMut(&ScmpError) + Send>;
// data_plane/underlay.rs (LEAF): pub fn probe(underlay: &SocketAddr) -> Result<SocketAddr>   // source address used to reach it
// data_plane/udp.rs (LEAF): struct Udp {src_port,dst_port,data: Vec<u8>} serialize/deserialize
// ffi adapters, so the socket FFI can accept C structs:
// ffi/policy.rs   (PATHS): pub unsafe fn adapt(p: *const ScionPolicy) -> Box<dyn PathPolicy>
// ffi/selector.rs (LEAF):  pub unsafe fn adapt(s: *const ScionSelector) -> Box<dyn PathSelector>
// ffi/scmp.rs     (LEAF):  pub unsafe fn adapt_handler(h: *const ScionScmpErrorHandler) -> ScmpErrorHandler
// The C policy/selector callbacks receive `struct scion_path_collection *` / `struct scion_path *` pointers into the Rust
// collection (they call the exported scion_path_collection_* functions on them), so the adapters must pass pointers
// to the live `PathCollection`/`Path` objects, never copies.
```

Everything exported to C is `#[unsafe(no_mangle)] pub extern "C" fn scion_...` / `#[unsafe(no_mangle)] pub static`, wrapped so
that a null-pointer assert (like the C `assert`) is `debug_assert`ed only; never unwind across FFI (the release profile
aborts on panic).

## Working on the shared tree

Several people edit this crate at once, each only their own files (see map). Other people's files may temporarily not
compile; if `cargo build` fails in a file you do not own, wait a minute and retry (use your own `CARGO_TARGET_DIR`, e.g.
`/tmp/claude-1000/target-<yourarea>`, so builds do not block each other). Do not edit foundation files except for small
additive fixes (tell the lead in your final report). Append new dependencies to `Cargo.toml` with a minimal edit.

## Additions after the sync with csnet ed865b6

```
src/control_plane/pki/{der,cert,cert_chain,trc}.rs   the control-plane PKI: a DER reader, X.509 certificates and their
                                                     rules, certificate chains, TRCs and TRC updates (CMS signed data)
src/control_plane/network_trcs.rs                    the TRCs of a network (Network::load_trcs, verify_chain,
                                                     fetch_chain, update_trcs); segment.rs verifies the AS entries
src/data_plane/path_cache.rs                         the paths of the destinations of unconnected sends
src/quic/{mod,session}.rs, ffi/quic.rs              scion_quic (feature `quic`): quinn-proto + rustls with the
                                                     RustCrypto provider of src/crypto.rs
tests/unit/quic, tests/unit/data_plane/socket_fixture.c   the C QUIC tests of csnet, run against the Rust client
```

## Additions after the sync with csnet 0c3d185

```
src/data_plane/checksum.rs                           the checksum of UDP and SCMP messages, which the socket sets
                                                     and verifies
benches/socket.rs                                    the benchmarks of csnet, as criterion benches (`cargo bench`),
                                                     with the topology benchmarks/topology.json
```

Sending and receiving do not allocate memory, as in csnet: the SCION header is serialized on the stack and sent with
the path and the data as the vectors of one `sendmsg`; a packet is received into a head buffer on the stack followed
by the buffers of the caller, and the data is moved to the start of them. `Packet`, `Udp`, `ScmpEcho` and `ScmpError`
borrow the buffers they are deserialized from. The received path is stored in a `Path` whose buffer is reused
(`scion_path_create()`).

## Additions after the sync with csnet 84654d0

```
src/control_plane/mod.rs                             the requests of a network to the control plane: fetch_segments,
                                                     fetch_chain, fetch_trc
src/control_plane/control_service/                   the control service as the API of the control plane: its
                                                     requests (gRPC), the topology file and the bootstrapper
src/control_plane/segment.rs                         the conversion and verification of the segments of a response
src/control_plane/endhost_api/                       the endhost API as the API of the control plane: the ConnectRPC
                                                     client over HTTP/1.1 (connectrpc.rs, std sockets), its requests
                                                     (mod.rs) and Topology::from_endhost_api (topology_api.rs)
src/crypto.rs, control_plane/endhost_api/tls.rs      https URLs of the endhost API (feature `https`, default): TLS 1.2
                                                     and 1.3 with rustls and the RustCrypto provider (ECDSA, RSA),
                                                     trusting a CA file, SSL_CERT_FILE or the system bundle
```

## Sync with csnet 5687d50

rsnet follows csnet main at 5687d50, except 2322b41 (picotls pinned to its merge of the AEAD fix, without the patch),
which is not ported yet, as it needs a download: `tests/unit/CMakeLists.txt` still pins picotls with the patch of
`tests/unit/quic/patches`. The endhost API
(`src/control_plane/endhost_api/`) calls http and https URLs (TLS with mbedTLS in csnet, rustls here); `unix:` URLs
are gone. Its sockets block, with timeouts of 10 s for the connection and for each send and receive
(`SO_RCVTIMEO`/`SO_SNDTIMEO` in csnet). `connectrpc.rs` parses what it has received of a response again after each
receive, as leniently as csnet's `parse_response()` (`parse_responses_like_csnet` pins what it accepts). Over TLS, a
body that ends with the connection needs close_notify, which rustls reports as an `UnexpectedEof` otherwise. The TLS
test data of the endhost API and the QUIC tests is shared in `tests/testdata/tls`, as csnet's `tests/unit/testdata/tls`,
with the rsnet-only RSA certificates (`generate.sh rsa`); the rsnet-only tests of the cipher suites and of RSA stay.
