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

//! ECDSA signatures with the mbedTLS of ESP-IDF, through esp32/components/scion_crypto/scion_crypto.c. The Wi-Fi of
//! ESP-IDF links that code anyway, the curves of the RustCrypto crates (P-256, P-384 and P-521) took about 330 KB of
//! the firmware.

use crate::control_plane::pki::der::{INTEGER, Reader, SEQUENCE};

unsafe extern "C" {
    fn scion_crypto_ecdsa_verify(
        bits: usize,
        key: *const u8,
        key_len: usize,
        hash: *const u8,
        hash_len: usize,
        signature: *const u8,
        signature_len: usize,
    ) -> i32;
}

/// The bytes of a coordinate (and of r and s) of a curve.
fn field_len(bits: usize) -> usize {
    bits.div_ceil(8)
}

/// Whether `point` is an uncompressed point of the curve of `bits` bits, the only encoding that mbedTLS imports.
pub fn is_point(bits: usize, point: &[u8]) -> bool {
    point.len() == 1 + 2 * field_len(bits) && point[0] == 0x04
}

/// r and s of a DER encoded ECDSA signature, each padded to the size of the curve.
fn raw_signature(bits: usize, der: &[u8]) -> Option<Vec<u8>> {
    let n = field_len(bits);
    let mut outer = Reader::new(der);
    let mut r = Reader::new(outer.read(SEQUENCE).ok()?);
    if !outer.is_empty() {
        return None;
    }
    let mut raw = vec![0u8; 2 * n];
    for half in raw.chunks_mut(n) {
        let int = r.read(INTEGER).ok()?;
        // A positive integer: a leading zero only before a byte with the high bit set
        let int = match int {
            [0, rest @ ..] if rest.first().is_some_and(|b| b & 0x80 != 0) => rest,
            [b, ..] if b & 0x80 == 0 => int,
            _ => return None,
        };
        if int.len() > n {
            return None;
        }
        half[n - int.len()..].copy_from_slice(int);
    }
    r.is_empty().then_some(raw)
}

/// Verifies a DER encoded ECDSA signature of a hash with an uncompressed public key of the NIST curve of `bits` bits.
pub fn ecdsa_verify(bits: usize, point: &[u8], hash: &[u8], signature: &[u8]) -> bool {
    let Some(raw) = raw_signature(bits, signature) else {
        return false;
    };
    // SAFETY: the pointers and lengths are those of the slices, which the function only reads
    let rc = unsafe {
        scion_crypto_ecdsa_verify(
            bits,
            point.as_ptr(),
            point.len(),
            hash.as_ptr(),
            hash.len(),
            raw.as_ptr(),
            raw.len(),
        )
    };
    rc == 0
}
