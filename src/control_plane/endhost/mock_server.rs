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

//! A mock server of the endhost API for the tests, like `mock_server.c` of csnet: a thread answers one connection
//! with each reply, in order.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use prost::Message;

use crate::control_plane::proto;
use crate::ia::Ia;

/// The answer of the mock server to one connection.
#[derive(Clone, Debug, Default)]
pub struct MockReply {
    /// The path of the request, the server answers 400 to another one.
    pub path: String,
    /// The protobuf message of the request, `None` for any, else 400 to another one.
    pub request: Option<Vec<u8>>,
    /// The HTTP response, `None` to close the connection without an answer.
    pub response: Option<Vec<u8>>,
    /// Whether the server keeps the connection open after the response, until the client closes it.
    pub keep_open: bool,
}

impl MockReply {
    pub fn new(path: &str, response: Option<Vec<u8>>) -> MockReply {
        MockReply { path: path.to_string(), request: None, response, keep_open: false }
    }
}

/// A server in a thread that answers one connection with each reply, in order.
pub struct MockServer {
    pub url: String,
    /// The path of the Unix socket, `None` for TCP.
    unix_path: Option<PathBuf>,
    thread: JoinHandle<()>,
}

/// The time that a test has to make all its requests, after which the server fails the test instead of waiting forever.
const TIME_LIMIT: Duration = Duration::from_secs(10);

/// Retries a non-blocking accept until it succeeds, and fails the test after the time limit.
fn until_deadline<T>(mut accept: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + TIME_LIMIT;
    loop {
        if let Some(conn) = accept() {
            return conn;
        }
        assert!(Instant::now() < deadline, "the mock server did not get all its connections");
        thread::sleep(Duration::from_millis(1));
    }
}

/// A connection to the mock server.
trait Connection: Read + Write {}
impl<T: Read + Write> Connection for T {}

/// Reads a request, its header and as many bytes of body as the header announces, and returns whether it is the
/// request of the reply.
fn read_request(conn: &mut dyn Connection, reply: &MockReply) -> bool {
    let mut request = Vec::new();
    let mut body_start = None;
    let mut body_len = 0;
    let mut buf = [0u8; 4096];
    while request.len() < 65535 {
        let received = match conn.read(&mut buf) {
            Ok(0) | Err(_) => return false,
            Ok(n) => n,
        };
        request.extend_from_slice(&buf[..received]);
        if body_start.is_none() {
            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                body_start = Some(end + 4);
                let header = String::from_utf8_lossy(&request[..end]).into_owned();
                body_len = header
                    .find("Content-Length: ")
                    .map(|i| {
                        let digits: String =
                            header[i + "Content-Length: ".len()..].chars().take_while(char::is_ascii_digit).collect();
                        digits.parse().unwrap_or(0)
                    })
                    .unwrap_or(0);
            }
        }
        if body_start.is_some_and(|start| request.len() - start >= body_len) {
            break;
        }
    }

    let request_line = format!("POST {} HTTP/1.1\r\n", reply.path);
    let Some(body_start) = body_start.filter(|_| request.starts_with(request_line.as_bytes())) else {
        return false;
    };
    reply.request.as_ref().is_none_or(|expected| {
        body_len == expected.len()
            && request.len() >= body_start + body_len
            && &request[body_start..][..body_len] == expected
    })
}

impl MockServer {
    /// Starts a mock server on a free port of the loopback interface, or on a Unix socket.
    pub fn start(replies: Vec<MockReply>, unix_socket: bool) -> MockServer {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let accept: Box<dyn FnMut() -> Box<dyn Connection> + Send>;
        let (url, unix_path) = if unix_socket {
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("rsnet-mock-{}-{n}.sock", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            accept = Box::new(move || {
                let conn = until_deadline(|| listener.accept().ok().map(|(conn, _)| conn));
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(TIME_LIMIT)).unwrap();
                Box::new(conn)
            });
            (format!("unix:{}", path.display()), Some(path))
        } else {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            listener.set_nonblocking(true).unwrap();
            accept = Box::new(move || {
                let conn = until_deadline(|| listener.accept().ok().map(|(conn, _)| conn));
                conn.set_nonblocking(false).unwrap();
                conn.set_read_timeout(Some(TIME_LIMIT)).unwrap();
                Box::new(conn)
            });
            (format!("http://127.0.0.1:{port}/api"), None)
        };

        let mut accept = accept;
        let thread = thread::spawn(move || {
            let bad_request = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
            let mut all_expected = true;
            for reply in &replies {
                let mut conn = accept();
                if !read_request(&mut *conn, reply) {
                    all_expected = false;
                    let _ = conn.write_all(bad_request);
                } else if let Some(response) = &reply.response {
                    let _ = conn.write_all(response);
                }
                if reply.keep_open {
                    let mut buf = [0u8; 256];
                    while conn.read(&mut buf).is_ok_and(|n| n > 0) {}
                }
            }
            assert!(all_expected, "the mock server got an unexpected request");
        });
        MockServer { url, unix_path, thread }
    }

    /// Waits until the mock server has answered all the connections, and fails if it did not answer them all, or if a
    /// request was not the expected one.
    pub fn stop(self) {
        let result = self.thread.join();
        if let Some(path) = &self.unix_path {
            let _ = std::fs::remove_file(path);
        }
        result.unwrap();
    }
}

/// An HTTP response with the status 200 and a body.
pub fn ok_response(body: &[u8]) -> Vec<u8> {
    let mut response =
        format!("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\nContent-Length: {}\r\n\r\n", body.len())
            .into_bytes();
    response.extend_from_slice(body);
    response
}

/// The HTTP response of ListUnderlays with the routers of 1-ff00:0:111, and of 1-ff00:0:112 if it is a local AS too.
pub fn underlays_response(two_local_ases: bool) -> Vec<u8> {
    let ia_111 = Ia::parse("1-ff00:0:111").unwrap().0;
    let ia_112 = Ia::parse("1-ff00:0:112").unwrap().0;
    let router = proto::Router {
        isd_as: ia_111,
        address: b"192.0.2.1:30042".to_vec(),
        interfaces: vec![1, 2],
        direct_ports: None,
    };
    let other_router = proto::Router {
        isd_as: ia_112,
        address: b"[2001:db8::1]:30042".to_vec(),
        interfaces: vec![3],
        direct_ports: None,
    };
    let local_ases = [proto::LocalAs { isd_as: ia_111, mtu: 1472 }, proto::LocalAs { isd_as: ia_112, mtu: 1472 }];
    let udp = proto::UdpUnderlay {
        routers: vec![router, other_router],
        local_ases: local_ases[..if two_local_ases { 2 } else { 1 }].to_vec(),
    };
    let response = proto::ListUnderlaysResponse { udp: Some(udp), snap: None };
    ok_response(&response.encode_to_vec())
}
