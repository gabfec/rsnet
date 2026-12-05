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

//! A mock control service for the tests, like `mock_control_service.c` of csnet: a thread answers one connection with
//! each reply, in order, over HTTP/2, and refuses the connections after the last one.

use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const GRPC_INVALID_ARGUMENT: i32 = 3;
const GRPC_UNIMPLEMENTED: i32 = 12;

/// The answer of the mock control service to one connection, which has one gRPC request.
#[derive(Clone, Debug)]
pub struct MockGrpcReply {
    /// The path of the request, the control service answers UNIMPLEMENTED to another one.
    pub path: String,
    /// The protobuf message of the request, `None` for any, else INVALID_ARGUMENT to another one.
    pub request: Option<Vec<u8>>,
    /// The gRPC status of the answer, 0 for OK, `None` to send none.
    pub grpc_status: Option<i32>,
    /// The protobuf message of the answer, `None` for none.
    pub message: Option<Vec<u8>>,
    /// Whether the message is compressed with gzip.
    pub gzip: bool,
}

impl MockGrpcReply {
    /// A reply with the status OK and without a message to a request of a path.
    pub fn new(path: &str) -> MockGrpcReply {
        MockGrpcReply { path: path.to_string(), request: None, grpc_status: Some(0), message: None, gzip: false }
    }
}

/// A control service in a thread that answers one connection with each reply, in order, over HTTP/2.
pub struct MockControlService {
    pub addr: SocketAddr,
    /// The gRPC messages of the requests, without their prefix of 5 bytes.
    pub requests: Arc<Mutex<Vec<Vec<u8>>>>,
    thread: JoinHandle<()>,
}

/// The CRC-32 of gzip (RFC 1952).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

/// Compresses a message with gzip, in stored DEFLATE blocks.
pub fn gzip(message: &[u8]) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
    let mut blocks = message.chunks(0xffff).peekable();
    if blocks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(block) = blocks.next() {
        let len = block.len() as u16;
        out.push(u8::from(blocks.peek().is_none()));
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(block);
    }
    out.extend_from_slice(&crc32(message).to_le_bytes());
    out.extend_from_slice(&(message.len() as u32).to_le_bytes());
    out
}

/// The gRPC status of the answer to a request.
fn answer_status(reply: &MockGrpcReply, path: &str, request: &[u8]) -> Option<i32> {
    if path != reply.path {
        return Some(GRPC_UNIMPLEMENTED);
    }
    if reply.request.as_ref().is_some_and(|expected| request.len() < 5 || &request[5..] != expected.as_slice()) {
        return Some(GRPC_INVALID_ARGUMENT);
    }
    reply.grpc_status
}

impl MockControlService {
    /// Starts a mock control service on a free port of the loopback interface.
    pub fn start(replies: Vec<MockGrpcReply>) -> MockControlService {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            // A test that does not make all the requests fails instead of waiting forever
            let serve = async move {
                let mut listener = Some(tokio::net::TcpListener::from_std(listener).unwrap());
                for (i, reply) in replies.iter().enumerate() {
                    let (socket, _) = listener.as_ref().unwrap().accept().await.unwrap();
                    // A request after the last one is refused
                    if i == replies.len() - 1 {
                        listener = None;
                    }
                    let Ok(mut conn) = h2::server::handshake(socket).await else { continue };
                    while let Some(Ok((request, mut respond))) = conn.accept().await {
                        let path = request.uri().path().to_string();
                        let mut body = request.into_body();
                        let mut data = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            let _ = body.flow_control().release_capacity(chunk.len());
                            data.extend_from_slice(&chunk);
                        }
                        captured.lock().unwrap().push(data.get(5..).unwrap_or_default().to_vec());

                        let status = answer_status(reply, &path, &data);
                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let Ok(mut stream) = respond.send_response(response, false) else { continue };
                        if let (Some(message), Some(0)) = (&reply.message, status) {
                            let message = if reply.gzip { gzip(message) } else { message.clone() };
                            let mut framed = vec![u8::from(reply.gzip)];
                            framed.extend_from_slice(&(message.len() as u32).to_be_bytes());
                            framed.extend_from_slice(&message);
                            let _ = stream.send_data(bytes::Bytes::from(framed), false);
                        }
                        // The status follows in the trailers
                        let mut trailers = http::HeaderMap::new();
                        if let Some(status) = status {
                            trailers.insert("grpc-status", status.to_string().parse().unwrap());
                        }
                        let _ = stream.send_trailers(trailers);
                    }
                }
            };
            let served = runtime.block_on(async { tokio::time::timeout(Duration::from_secs(10), serve).await });
            served.expect("the mock control service did not get all its connections");
        });
        MockControlService { addr, requests, thread }
    }

    /// Waits until the mock control service has answered all the connections, and fails if it did not answer them
    /// all.
    pub fn stop(self) {
        self.thread.join().unwrap();
    }
}
