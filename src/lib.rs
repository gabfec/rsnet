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

//! rsnet: a Rust implementation of csnet, a library for communicating over a SCION network.
//!
//! The library has a [BSD-socket-like](https://en.wikipedia.org/wiki/Berkeley_sockets) Rust API (see [`api`]) and
//! exports the same C API as csnet (see the headers in `include/scion`) from the module `ffi`.

pub mod addr;
pub mod common;
pub mod control_plane;
pub mod data_plane;
pub mod error;
pub mod ia;
pub mod util;
#[cfg(feature = "https")]
pub mod crypto;
#[cfg(feature = "quic")]
pub mod quic;

pub use error::{Error, Result};
pub use ia::Ia;
pub mod api;
pub mod ffi;
