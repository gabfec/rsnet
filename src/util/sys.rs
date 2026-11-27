// Copyright 2026 ETH Zurich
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

//! Constants of the socket API that the `libc` crate does not define on every platform.
//!
//! The error queue and `MSG_CONFIRM` only exist on Linux. On the other platforms the flags are 0, which no program
//! can set in a meaningful way, and the functions that need the error queue return an error.

/// Receives from the error queue of the socket, where the Linux kernel puts the transmit timestamps.
#[cfg(target_os = "linux")]
pub const MSG_ERRQUEUE: i32 = libc::MSG_ERRQUEUE;
#[cfg(not(target_os = "linux"))]
pub const MSG_ERRQUEUE: i32 = 0;

/// Tells the link layer that the path to the destination works.
#[cfg(target_os = "linux")]
pub const MSG_CONFIRM: i32 = libc::MSG_CONFIRM;
#[cfg(not(target_os = "linux"))]
pub const MSG_CONFIRM: i32 = 0;

/// The raw socket type. lwIP of the ESP-IDF has it, but the `libc` crate does not define it for that target.
#[cfg(not(target_os = "espidf"))]
pub const SOCK_RAW: i32 = libc::SOCK_RAW;
#[cfg(target_os = "espidf")]
pub const SOCK_RAW: i32 = 3;
