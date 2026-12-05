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

//! A blocking gRPC client for unary calls over cleartext HTTP/2 (prior knowledge), like `http2_rpc.c` of csnet.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::{Request, Version};

use crate::error::{Error, Result};

/// The timeout for connecting to the control service and for waiting for its response.
const TIMEOUT: Duration = Duration::from_secs(5);

/// The result of a unary gRPC call.
#[derive(Debug, PartialEq, Eq)]
pub struct Response {
    /// The `grpc-status` of the call, or `None` if the server did not send one.
    pub status: Option<i32>,
    /// The (decompressed) protobuf message of the response, without the gRPC framing.
    pub message: Vec<u8>,
}

/// Calls the method `path` (for example `/proto.control_plane.v1.SegmentLookupService/Segments`) of the gRPC server
/// at `addr` with the protobuf message `request`.
///
/// Returns an error if the connection or the HTTP/2 exchange fails; a gRPC status that is not OK is not an error of
/// this function, but reported in the response.
pub fn unary_call(addr: SocketAddr, path: &str, request: &[u8]) -> Result<Response> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Error::ControlServiceRequestFail)?;
    runtime.block_on(async { tokio::time::timeout(TIMEOUT, call(addr, path, request)).await })
        .unwrap_or(Err(Error::ControlServiceRequestFail))
}

async fn call(addr: SocketAddr, path: &str, request: &[u8]) -> Result<Response> {
    let tcp = tokio::net::TcpStream::connect(addr).await.map_err(|_| Error::ControlServiceConnectFail)?;
    let _ = tcp.set_nodelay(true);

    let (send_request, connection) =
        h2::client::handshake(tcp).await.map_err(|_| Error::ControlServiceRequestFail)?;
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    let result = exchange(send_request, addr, path, request).await;
    connection_task.abort();
    result
}

async fn exchange(
    send_request: h2::client::SendRequest<Bytes>, addr: SocketAddr, path: &str, request: &[u8],
) -> Result<Response> {
    let fail = |_| Error::ControlServiceRequestFail;

    let uri = format!("http://{}{}", addr, path);
    let http_request = Request::builder()
        .method("POST")
        .uri(uri)
        .version(Version::HTTP_2)
        .header("te", "trailers")
        .header("content-type", "application/grpc+proto")
        .header("grpc-accept-encoding", "identity, deflate, gzip")
        .header("user-agent", "grpc-rsnet/custom")
        .body(())
        .map_err(|_| Error::ControlServiceRequestFail)?;

    let mut ready = send_request.ready().await.map_err(fail)?;
    let (response, mut stream) = ready.send_request(http_request, false).map_err(fail)?;

    let mut framed = BytesMut::with_capacity(request.len() + 5);
    framed.extend_from_slice(&[0]);
    framed.extend_from_slice(&(request.len() as u32).to_be_bytes());
    framed.extend_from_slice(request);
    stream.send_data(framed.freeze(), true).map_err(fail)?;

    let response = response.await.map_err(fail)?;
    let mut status = response
        .headers()
        .get("grpc-status")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().parse::<i32>().unwrap_or(0));
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(fail)?;
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    if let Some(trailers) = body.trailers().await.map_err(fail)? {
        if let Some(v) = trailers.get("grpc-status").and_then(|v| v.to_str().ok()) {
            status = Some(v.trim().parse::<i32>().unwrap_or(0));
        }
    }

    let message = decode_message(&data)?;
    Ok(Response { status, message })
}

/// Removes the gRPC framing (a compression flag and the length of the message) and decompresses the message if
/// necessary. An empty body (for example for an error status) results in an empty message.
pub fn decode_message(data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 5 {
        return Ok(Vec::new());
    }
    let compressed = data[0] == 1;
    let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    let payload = &data[5..];
    let payload = &payload[..payload.len().min(len)];
    if !compressed {
        return Ok(payload.to_vec());
    }
    gunzip(payload).ok_or(Error::ControlServiceResponseInvalid)
}

fn gunzip(data: &[u8]) -> Option<Vec<u8>> {
    // A minimal gzip + inflate decoder is implemented in `inflate`, to not depend on zlib.
    if data.len() < 18 || data[0] != 0x1f || data[1] != 0x8b || data[2] != 8 {
        return None;
    }
    let flags = data[3];
    let mut pos = 10;
    if flags & 0x04 != 0 {
        let xlen = usize::from(*data.get(pos)?) | (usize::from(*data.get(pos + 1)?) << 8);
        pos += 2 + xlen;
    }
    if flags & 0x08 != 0 {
        while *data.get(pos)? != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flags & 0x10 != 0 {
        while *data.get(pos)? != 0 {
            pos += 1;
        }
        pos += 1;
    }
    if flags & 0x02 != 0 {
        pos += 2;
    }
    if pos > data.len() {
        return None;
    }
    let body = &data[pos..data.len().saturating_sub(8)];
    inflate::inflate(body)
}

mod inflate {
    //! A small DEFLATE decoder (RFC 1951).

    struct Bits<'a> {
        data: &'a [u8],
        pos: usize,
        bit: u32,
        nbits: u32,
    }

    impl Bits<'_> {
        fn need(&mut self, n: u32) -> Option<()> {
            while self.nbits < n {
                let byte = *self.data.get(self.pos)?;
                self.pos += 1;
                self.bit |= u32::from(byte) << self.nbits;
                self.nbits += 8;
            }
            Some(())
        }

        fn get(&mut self, n: u32) -> Option<u32> {
            if n == 0 {
                return Some(0);
            }
            self.need(n)?;
            let v = self.bit & ((1u32 << n) - 1);
            self.bit >>= n;
            self.nbits -= n;
            Some(v)
        }
    }

    struct Huffman {
        counts: [u16; 16],
        symbols: Vec<u16>,
    }

    impl Huffman {
        fn new(lengths: &[u8]) -> Huffman {
            let mut counts = [0u16; 16];
            for &l in lengths {
                counts[usize::from(l)] += 1;
            }
            counts[0] = 0;
            let mut offs = [0u16; 16];
            for i in 1..16 {
                offs[i] = offs[i - 1] + counts[i - 1];
            }
            let mut symbols = vec![0u16; lengths.len()];
            for (sym, &l) in lengths.iter().enumerate() {
                if l != 0 {
                    symbols[usize::from(offs[usize::from(l)])] = sym as u16;
                    offs[usize::from(l)] += 1;
                }
            }
            Huffman { counts, symbols }
        }

        fn decode(&self, bits: &mut Bits) -> Option<u16> {
            let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
            for len in 1..16 {
                code |= bits.get(1)? as i32;
                let count = i32::from(self.counts[len]);
                if code - count < first {
                    return self.symbols.get((index + (code - first)) as usize).copied();
                }
                index += count;
                first += count;
                first <<= 1;
                code <<= 1;
            }
            None
        }
    }

    const LEN_BASE: [u16; 29] =
        [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEN_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097,
        6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] =
        [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

    fn codes(bits: &mut Bits, out: &mut Vec<u8>, lit: &Huffman, dist: &Huffman) -> Option<()> {
        loop {
            let sym = lit.decode(bits)?;
            match sym {
                0..=255 => out.push(sym as u8),
                256 => return Some(()),
                _ => {
                    let s = usize::from(sym) - 257;
                    if s >= 29 {
                        return None;
                    }
                    let len = usize::from(LEN_BASE[s]) + bits.get(u32::from(LEN_EXTRA[s]))? as usize;
                    let d = usize::from(dist.decode(bits)?);
                    if d >= 30 {
                        return None;
                    }
                    let distance = usize::from(DIST_BASE[d]) + bits.get(u32::from(DIST_EXTRA[d]))? as usize;
                    if distance > out.len() {
                        return None;
                    }
                    for _ in 0..len {
                        out.push(out[out.len() - distance]);
                    }
                }
            }
        }
    }

    pub fn inflate(data: &[u8]) -> Option<Vec<u8>> {
        let mut bits = Bits { data, pos: 0, bit: 0, nbits: 0 };
        let mut out = Vec::new();
        loop {
            let last = bits.get(1)?;
            match bits.get(2)? {
                0 => {
                    bits.bit = 0;
                    bits.nbits = 0;
                    let hdr = data.get(bits.pos..bits.pos + 4)?;
                    let len = usize::from(u16::from_le_bytes([hdr[0], hdr[1]]));
                    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                    if nlen != !(len as u16) {
                        return None;
                    }
                    bits.pos += 4;
                    out.extend_from_slice(data.get(bits.pos..bits.pos + len)?);
                    bits.pos += len;
                }
                1 => {
                    let mut l = [0u8; 288];
                    l[..144].fill(8);
                    l[144..256].fill(9);
                    l[256..280].fill(7);
                    l[280..].fill(8);
                    codes(&mut bits, &mut out, &Huffman::new(&l), &Huffman::new(&[5u8; 30]))?;
                }
                2 => {
                    let nlen = bits.get(5)? as usize + 257;
                    let ndist = bits.get(5)? as usize + 1;
                    let ncode = bits.get(4)? as usize + 4;
                    const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];
                    let mut lengths = [0u8; 320];
                    for &o in ORDER.iter().take(ncode) {
                        lengths[o] = bits.get(3)? as u8;
                    }
                    let lencode = Huffman::new(&lengths[..19]);
                    let mut lengths = [0u8; 320];
                    let mut i = 0;
                    while i < nlen + ndist {
                        let sym = lencode.decode(&mut bits)?;
                        if sym < 16 {
                            lengths[i] = sym as u8;
                            i += 1;
                        } else {
                            let (prev, rep) = match sym {
                                16 => {
                                    if i == 0 {
                                        return None;
                                    }
                                    (lengths[i - 1], 3 + bits.get(2)? as usize)
                                }
                                17 => (0, 3 + bits.get(3)? as usize),
                                _ => (0, 11 + bits.get(7)? as usize),
                            };
                            if i + rep > nlen + ndist {
                                return None;
                            }
                            for _ in 0..rep {
                                lengths[i] = prev;
                                i += 1;
                            }
                        }
                    }
                    let lit = Huffman::new(&lengths[..nlen]);
                    let dist = Huffman::new(&lengths[nlen..nlen + ndist]);
                    codes(&mut bits, &mut out, &lit, &dist)?;
                }
                _ => return None,
            }
            if last == 1 {
                return Some(out);
            }
        }
    }
}
