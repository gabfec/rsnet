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

// Without the feature `https`, the TLS mode is left out
#![cfg_attr(not(feature = "https"), allow(dead_code, unused_imports))]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::Arc;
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
    /// With TLS, whether the client rejects the certificate of the server, so that the handshake fails.
    pub rejected: bool,
    /// With TLS, whether the server closes the connection without close_notify.
    pub no_close_notify: bool,
}

impl MockReply {
    pub fn new(path: &str, response: Option<Vec<u8>>) -> MockReply {
        MockReply { path: path.to_string(), response, ..Default::default() }
    }
}

/// A server in a thread that answers one connection with each reply, in order.
pub struct MockServer {
    pub url: String,
    /// The port on the loopback interface.
    pub port: u16,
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
trait Connection: Read + Write + Send {}
impl<T: Read + Write + Send> Connection for T {}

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

/// A connection that the mock server accepted, over TLS if the server has a TLS configuration.
enum MockConnection {
    Plain(Box<dyn Connection>),
    #[cfg(feature = "https")]
    Tls(Box<rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>>),
}

impl MockConnection {
    fn conn(&mut self) -> &mut dyn Connection {
        match self {
            MockConnection::Plain(conn) => &mut **conn,
            #[cfg(feature = "https")]
            MockConnection::Tls(conn) => &mut **conn,
        }
    }
}

/// Reads until the client closes the connection.
fn read_until_closed(conn: &mut dyn Connection) {
    let mut buf = [0u8; 256];
    while conn.read(&mut buf).is_ok_and(|n| n > 0) {}
}

/// Answers a connection with a reply. Returns whether the request was the expected one.
fn serve(mut conn: MockConnection, reply: &MockReply) -> bool {
    if reply.rejected {
        // The handshake fails, as the client rejects the certificate
        #[cfg(feature = "https")]
        if let MockConnection::Tls(tls) = &mut conn {
            while tls.conn.is_handshaking() && tls.conn.complete_io(&mut tls.sock).is_ok() {}
        }
        return true;
    }

    let bad_request = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    let expected = read_request(conn.conn(), reply);
    if !expected {
        let _ = conn.conn().write_all(bad_request);
    } else if let Some(response) = &reply.response {
        let _ = conn.conn().write_all(response);
    }
    if reply.keep_open {
        read_until_closed(conn.conn());
    }
    #[cfg(feature = "https")]
    if let MockConnection::Tls(tls) = &mut conn {
        if !reply.no_close_notify {
            tls.conn.send_close_notify();
            let _ = tls.conn.complete_io(&mut tls.sock);
        }
    }
    expected
}

/// Accepts a connection before the time limit.
fn accept_tcp(listener: &TcpListener) -> std::net::TcpStream {
    let conn = until_deadline(|| listener.accept().ok().map(|(conn, _)| conn));
    conn.set_nonblocking(false).unwrap();
    conn.set_read_timeout(Some(TIME_LIMIT)).unwrap();
    conn
}

/// Answers the connections of a listener with the replies, in a thread.
fn spawn(replies: Vec<MockReply>, mut accept: Box<dyn FnMut() -> MockConnection + Send>) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut all_expected = true;
        for reply in &replies {
            all_expected &= serve(accept(), reply);
        }
        assert!(all_expected, "the mock server got an unexpected request");
    })
}

/// The path of a file of the test data of TLS, which the QUIC tests share, see tests/testdata/tls/generate.sh.
pub fn tls_file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/tls").join(name)
}

/// The private key of server.key, a P-256 key in PKCS#8.
#[cfg(feature = "https")]
fn server_key() -> p256::ecdsa::SigningKey {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let key = PrivateKeyDer::from_pem_file(tls_file("server.key")).unwrap();
    let der = key.secret_der();
    // The ECPrivateKey in the PKCS#8 structure: version 1 and the private key of 32 bytes
    let start = der.windows(5).position(|w| w == [0x02, 0x01, 0x01, 0x04, 0x20]).unwrap() + 5;
    p256::ecdsa::SigningKey::from_slice(&der[start..start + 32]).unwrap()
}

/// The signing key of the mock server, ECDSA with P-256 and SHA-256.
#[cfg(feature = "https")]
#[derive(Debug)]
struct EcdsaKey(p256::ecdsa::SigningKey);

#[cfg(feature = "https")]
impl rustls::sign::SigningKey for EcdsaKey {
    fn choose_scheme(&self, offered: &[rustls::SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        offered
            .contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| Box::new(EcdsaSigner(self.0.clone())) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::ECDSA
    }
}

#[cfg(feature = "https")]
#[derive(Debug)]
struct EcdsaSigner(p256::ecdsa::SigningKey);

#[cfg(feature = "https")]
impl rustls::sign::Signer for EcdsaSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        use p256::ecdsa::signature::Signer;
        let signature: p256::ecdsa::Signature = self.0.sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// The private key of rsa_server.key, an RSA key in PKCS#8.
#[cfg(feature = "https")]
fn rsa_server_key() -> rsa::RsaPrivateKey {
    use rsa::pkcs8::DecodePrivateKey;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let key = PrivateKeyDer::from_pem_file(tls_file("rsa_server.key")).unwrap();
    rsa::RsaPrivateKey::from_pkcs8_der(key.secret_der()).unwrap()
}

/// The RSA signing key of the mock server: PSS with SHA-256, which TLS 1.3 requires, or else PKCS #1 v1.5 with
/// SHA-256 for TLS 1.2.
#[cfg(feature = "https")]
#[derive(Debug)]
struct RsaKey(rsa::RsaPrivateKey);

#[cfg(feature = "https")]
impl rustls::sign::SigningKey for RsaKey {
    fn choose_scheme(&self, offered: &[rustls::SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
        [rustls::SignatureScheme::RSA_PSS_SHA256, rustls::SignatureScheme::RSA_PKCS1_SHA256]
            .into_iter()
            .find(|scheme| offered.contains(scheme))
            .map(|scheme| Box::new(RsaSigner(self.0.clone(), scheme)) as Box<dyn rustls::sign::Signer>)
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        rustls::SignatureAlgorithm::RSA
    }
}

#[cfg(feature = "https")]
#[derive(Debug)]
struct RsaSigner(rsa::RsaPrivateKey, rustls::SignatureScheme);

#[cfg(feature = "https")]
impl rustls::sign::Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        use sha2::Digest;
        let hashed = sha2::Sha256::digest(message);
        let signature = if self.1 == rustls::SignatureScheme::RSA_PSS_SHA256 {
            self.0.sign_with_rng(&mut rand_core::OsRng, rsa::pss::Pss::new::<sha2::Sha256>(), &hashed)
        } else {
            self.0.sign(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &hashed)
        };
        signature.map_err(|e| rustls::Error::General(e.to_string()))
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        self.1
    }
}

/// The TLS configuration of the mock server, with a certificate of the test data and cipher suites.
#[cfg(feature = "https")]
fn server_config(cert_name: &str, suites: &[rustls::SupportedCipherSuite]) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let chain = vec![CertificateDer::from_pem_file(tls_file(cert_name)).unwrap()];
    // The certificates of RSA have the key rsa_server.key, the others server.key
    let signing_key: Arc<dyn rustls::sign::SigningKey> =
        if cert_name.starts_with("rsa_") { Arc::new(RsaKey(rsa_server_key())) } else { Arc::new(EcdsaKey(server_key())) };
    let key = Arc::new(rustls::sign::CertifiedKey::new(chain, signing_key));
    let provider = rustls::crypto::CryptoProvider { cipher_suites: suites.to_vec(), ..crate::crypto::provider() };
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCert(key)));
    Arc::new(config)
}

#[cfg(feature = "https")]
#[derive(Debug)]
struct SingleCert(Arc<rustls::sign::CertifiedKey>);

#[cfg(feature = "https")]
impl rustls::server::ResolvesServerCert for SingleCert {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

impl MockServer {
    /// Starts a mock server over TLS on a free port of the loopback interface, `https://localhost:<port>/api`, which
    /// presents a certificate of the test data, server.pem (localhost and 127.0.0.1) or wrong_name.pem, with
    /// server.key.
    #[cfg(feature = "https")]
    pub fn start_tls(replies: Vec<MockReply>, cert_name: &str) -> MockServer {
        Self::start_tls_with(replies, cert_name, &crate::crypto::provider().cipher_suites)
    }

    /// Starts a mock server over TLS that accepts only some cipher suites, and thus versions of TLS.
    #[cfg(feature = "https")]
    pub fn start_tls_with(replies: Vec<MockReply>, cert_name: &str, suites: &[rustls::SupportedCipherSuite]) -> MockServer {
        let config = server_config(cert_name, suites);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let accept = Box::new(move || {
            let conn = rustls::ServerConnection::new(config.clone()).unwrap();
            MockConnection::Tls(Box::new(rustls::StreamOwned::new(conn, accept_tcp(&listener))))
        });
        let thread = spawn(replies, accept);
        MockServer { url: format!("https://localhost:{port}/api"), port, thread }
    }

    /// Starts a mock server on a free port of the loopback interface, `http://127.0.0.1:<port>/api`.
    pub fn start(replies: Vec<MockReply>) -> MockServer {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let accept = Box::new(move || MockConnection::Plain(Box::new(accept_tcp(&listener))));
        let thread = spawn(replies, accept);
        MockServer { url: format!("http://127.0.0.1:{port}/api"), port, thread }
    }

    /// Waits until the mock server has answered all the connections, and fails if it did not answer them all, or if a
    /// request was not the expected one.
    pub fn stop(self) {
        let result = self.thread.join();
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

/// The HTTP response of ListUnderlays with the routers of 1-ff00:0:111 and 1-ff00:0:112, of which the first
/// `n_local_ases` are local ASes.
pub fn underlays_response(n_local_ases: usize) -> Vec<u8> {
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
        local_ases: local_ases[..n_local_ases].to_vec(),
    };
    let response = proto::ListUnderlaysResponse { udp: Some(udp), snap: None };
    ok_response(&response.encode_to_vec())
}
