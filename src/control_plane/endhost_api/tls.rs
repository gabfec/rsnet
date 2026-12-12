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

//! TLS of https URLs of the endhost API (feature `https`): TLS 1.2 or 1.3 with rustls and the crypto provider of
//! [`crate::crypto`], which verifies the certificate of the server for the host of the URL with the CA certificates of
//! a file or of the system, like csnet does with mbedTLS.
//!
//! The provider verifies the ECDSA (P-256 and P-384) and RSA (2048 to 8192 bits) signatures of the certificates of the
//! server and of its chain, and of the handshake.

use std::io::{ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

use super::connectrpc::Stream;
use crate::error::{Error, Result};

/// The largest file of CA certificates, larger than the bundles of the systems.
const MAX_CA_FILE_SIZE: u64 = 16 * 1024 * 1024;

/// The bundles of CA certificates of the systems, see the root_*.go files of the crypto/x509 package of Go.
#[cfg(not(target_os = "espidf"))]
const SYSTEM_CA_FILES: [&str; 8] = [
    "/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Gentoo, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora, RHEL 6
    "/etc/ssl/ca-bundle.pem",                            // openSUSE
    "/etc/pki/tls/cacert.pem",                           // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS, RHEL 7
    "/etc/ssl/cert.pem",                                 // Alpine, macOS, FreeBSD, OpenBSD
    "/usr/local/etc/ssl/cert.pem",                       // FreeBSD
    "/usr/local/share/certs/ca-root-nss.crt",            // FreeBSD
];

/// Adds the CA certificates of a PEM file (or of a file with one DER certificate) to the trust anchors. A bundle of a
/// system may have certificates that cannot be parsed, which are left out, but at least one has to be valid. Returns
/// [`Error::FileNotFound`] if the file cannot be read, and [`Error::TlsSetupFail`] if it has no valid certificate.
fn load_ca_file(roots: &mut RootCertStore, path: &Path) -> Result<()> {
    let mut file = std::fs::File::open(path).map_err(|_| Error::FileNotFound)?;
    let mut buf = Vec::new();
    // One byte more than the largest file tells that the file is too large
    (&mut file).take(MAX_CA_FILE_SIZE + 1).read_to_end(&mut buf).map_err(|_| Error::FileNotFound)?;
    if buf.len() as u64 > MAX_CA_FILE_SIZE {
        return Err(Error::TlsSetupFail);
    }

    let certs: Vec<CertificateDer<'static>> = if buf.windows(11).any(|w| w == b"-----BEGIN ") {
        CertificateDer::pem_slice_iter(&buf).filter_map(|cert| cert.ok()).collect()
    } else {
        vec![CertificateDer::from(buf)]
    };
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(Error::TlsSetupFail);
    }
    Ok(())
}

/// Adds the CA certificates of the system: the file of `SSL_CERT_FILE` if it is set, or else the first bundle of the
/// system that exists. The ESP32 has no CA certificates that rustls can use, see [`client_config`].
fn load_system_cas(roots: &mut RootCertStore) -> Result<()> {
    #[cfg(target_os = "espidf")]
    {
        let _ = roots;
        Err(Error::NotSupported)
    }
    #[cfg(not(target_os = "espidf"))]
    {
        if let Some(file) = std::env::var_os("SSL_CERT_FILE").filter(|file| !file.is_empty()) {
            return load_ca_file(roots, Path::new(&file));
        }
        let mut result = Err(Error::FileNotFound);
        for file in SYSTEM_CA_FILES {
            result = load_ca_file(roots, Path::new(file));
            if result != Err(Error::FileNotFound) {
                break;
            }
        }
        result
    }
}

/// The TLS configuration of an https server, which verifies the certificate of the server with the CA certificates of
/// a PEM file, or else of the system. The calls share it, and do not change it.
///
/// On the ESP32, the CA certificates of the system are not supported ([`Error::NotSupported`]): csnet uses the
/// certificate bundle of ESP-IDF, which mbedTLS reads and rustls cannot, and the library does not embed one of its
/// own, so a CA file is needed there.
pub fn client_config(ca_file: Option<&Path>) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    match ca_file {
        Some(file) => load_ca_file(&mut roots, file)?,
        None => load_system_cas(&mut roots)?,
    }
    // The server has to have a valid certificate for its name, with TLS 1.2 or 1.3
    let config = ClientConfig::builder_with_provider(Arc::new(crate::crypto::provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| Error::TlsSetupFail)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

/// A TLS connection to an https server.
pub(super) struct TlsStream {
    conn: ClientConnection,
    sock: Stream,
}

impl TlsStream {
    /// Writes the TLS data that rustls has to send. The socket has a timeout, after which the call fails, and an
    /// interrupted send is retried.
    fn flush(&mut self) -> Result<()> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(0) => return Err(Error::ControlServiceRequestFail),
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Error::ControlServiceRequestFail),
            }
        }
        Ok(())
    }

    /// Reads TLS data from the server, and processes it. Returns whether the server closed the connection. The socket
    /// has a timeout, after which the call fails, and an interrupted receive is retried.
    fn fill(&mut self) -> Result<bool> {
        let closed = match self.conn.read_tls(&mut self.sock) {
            Ok(n) => n == 0,
            Err(e) if e.kind() == ErrorKind::Interrupted => false,
            Err(_) => return Err(Error::ControlServiceRequestFail),
        };
        self.conn.process_new_packets().map_err(|_| Error::ControlServiceRequestFail)?;
        Ok(closed)
    }

    /// Makes the TLS handshake with an https server, which verifies its certificate for a name or an IP address. Fails
    /// with [`Error::ControlServiceConnectFail`] if the handshake fails, or if a send or receive of it times out.
    pub(super) fn handshake(sock: Stream, config: &Arc<ClientConfig>, name: &str) -> Result<TlsStream> {
        // The name that the certificate has to have, which is also the server name of SNI
        let name = ServerName::try_from(name.to_string()).map_err(|_| Error::TlsSetupFail)?;
        let conn = ClientConnection::new(config.clone(), name).map_err(|_| Error::TlsSetupFail)?;
        let mut tls = TlsStream { conn, sock };
        while tls.conn.is_handshaking() {
            let progress = if tls.conn.wants_write() {
                tls.flush().map(|()| false)
            } else {
                tls.fill()
            };
            match progress {
                Ok(false) => {}
                Ok(true) | Err(_) => return Err(Error::ControlServiceConnectFail),
            }
        }
        Ok(tls)
    }

    /// Sends all of a buffer.
    pub(super) fn send_all(&mut self, buf: &[u8]) -> Result<()> {
        let mut buf = buf;
        while !buf.is_empty() {
            let n = self.conn.writer().write(buf).map_err(|_| Error::ControlServiceRequestFail)?;
            buf = &buf[n..];
            self.flush()?;
        }
        Ok(())
    }

    /// Receives some bytes. Returns their number, 0 once the server has closed the connection, and whether the server
    /// closed the connection without close_notify, which truncates it, as an attacker can close it.
    pub(super) fn receive(&mut self, buf: &mut [u8]) -> Result<(usize, bool)> {
        loop {
            match self.conn.reader().read(buf) {
                // close_notify
                Ok(n) => return Ok((n, false)),
                Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok((0, true)),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => return Err(Error::ControlServiceRequestFail),
            }
            // A ticket of TLS 1.3 that follows the handshake, or a key update, may need an answer
            self.flush()?;
            self.fill()?;
        }
    }

    /// Sends close_notify, best effort, without waiting for the socket.
    pub(super) fn close(&mut self) {
        self.conn.send_close_notify();
        if self.sock.set_nonblocking().is_ok() {
            let _ = self.conn.write_tls(&mut self.sock);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Mutex;

    use super::super::connectrpc::{Address, Server, call};
    use super::super::mock_server::{MockReply, MockServer, tls_file};
    use super::*;
    use crate::crypto;

    const PROCEDURE: &str = "/scion.endhost.v1.UnderlayService/ListUnderlays";

    /// The tests that change SSL_CERT_FILE, which the whole process shares, hold this lock.
    pub(crate) static SSL_CERT_FILE: Mutex<()> = Mutex::new(());

    // Sets SSL_CERT_FILE, or unsets it if the value is None, and returns its previous value
    fn set_ssl_cert_file(value: Option<&Path>) -> Option<std::ffi::OsString> {
        let previous = std::env::var_os("SSL_CERT_FILE");
        // SAFETY: the tests that read or change SSL_CERT_FILE hold the lock SSL_CERT_FILE
        unsafe {
            match value {
                Some(value) => std::env::set_var("SSL_CERT_FILE", value),
                None => std::env::remove_var("SSL_CERT_FILE"),
            }
        }
        previous
    }

    fn restore_ssl_cert_file(previous: Option<std::ffi::OsString>) {
        set_ssl_cert_file(previous.as_deref().map(Path::new));
    }

    fn server(url: &str, ca: Option<&str>) -> Result<Server> {
        Server::new(url.as_bytes(), ca.map(tls_file).as_deref())
    }

    // The default port of an https URL is 443, and the certificate of the server is verified for its host, without the
    // brackets of an IPv6 address
    #[test]
    fn server_init_https() {
        let server = server("https://10.0.0.1/endhost/", Some("ca.pem")).unwrap();
        assert_eq!(server.addrs, [Address::Tcp("10.0.0.1:443".parse().unwrap())]);
        assert_eq!(server.host, b"10.0.0.1");
        assert_eq!(server.path_prefix, b"/endhost");
        assert!(server.tls.is_some());
        assert_eq!(server.tls_name.as_deref(), Some("10.0.0.1"));

        let server = Server::new(b"https://[::1]:8443", Some(&tls_file("ca.pem"))).unwrap();
        assert_eq!(server.addrs, [Address::Tcp("[::1]:8443".parse().unwrap())]);
        assert_eq!(server.host, b"[::1]:8443");
        assert_eq!(server.tls_name.as_deref(), Some("::1"));

        let server = Server::new(b"https://localhost:8443/api", Some(&tls_file("ca.pem"))).unwrap();
        assert_eq!(server.tls_name.as_deref(), Some("localhost"));

        // An http URL does not use TLS, nor the file of CA certificates
        let server = Server::new(b"http://10.0.0.1", Some(Path::new("/nonexistent/ca.pem"))).unwrap();
        assert!(server.tls.is_none());
        assert!(server.tls_name.is_none());

        for url in ["https://10.0.0.1:0", "https://", "https://10.0.0.1/a?b"] {
            assert_eq!(Server::new(url.as_bytes(), None).unwrap_err(), Error::AddrInvalid, "{url}");
        }
    }

    // A file of CA certificates that cannot be read is not found, and one without a certificate is not a valid setup
    #[test]
    fn server_init_https_ca_files() {
        let init = |ca: &Path| Server::new(b"https://10.0.0.1", Some(ca)).map(|_| ()).unwrap_err();
        assert_eq!(init(Path::new("/nonexistent/ca.pem")), Error::FileNotFound);
        assert_eq!(init(&tls_file("")), Error::FileNotFound);
        assert_eq!(init(&tls_file("server.key")), Error::TlsSetupFail);
        assert_eq!(init(&tls_file("generate.sh")), Error::TlsSetupFail);

        // The CA certificates of the system are those of SSL_CERT_FILE if it is set
        let _lock = SSL_CERT_FILE.lock().unwrap_or_else(|e| e.into_inner());
        let previous = set_ssl_cert_file(Some(Path::new("/nonexistent/ca.pem")));
        let missing = Server::new(b"https://10.0.0.1", None).map(|_| ());
        set_ssl_cert_file(Some(&tls_file("ca.pem")));
        let found = Server::new(b"https://10.0.0.1", None).map(|_| ());
        restore_ssl_cert_file(previous);
        assert_eq!(missing, Err(Error::FileNotFound));
        assert_eq!(found, Ok(()));
    }

    // Calls the procedure on a mock server over TLS, which presents a certificate, at a host of the loopback interface,
    // with the CA certificates of a file of the test data, or of the system if it is None
    fn call_tls_with(mock: MockServer, host: &str, ca: Option<&str>) -> Result<Vec<u8>> {
        let url = format!("https://{host}:{}/api", mock.port);
        let server = server(&url, ca).unwrap();
        let result = call(&server, PROCEDURE, &[]);
        mock.stop();
        result
    }

    fn call_tls(reply: &MockReply, cert: &str, host: &str, ca: Option<&str>) -> Result<Vec<u8>> {
        call_tls_with(MockServer::start_tls(vec![reply.clone()], cert), host, ca)
    }

    // Calls the procedure over TLS with the test CA, and checks the message of the response
    fn assert_call_tls(reply: &MockReply, host: &str, expected: &str) {
        assert_eq!(call_tls(reply, "server.pem", host, Some("ca.pem")).unwrap(), expected.as_bytes());
    }

    fn reply(response: &str) -> MockReply {
        MockReply::new(&format!("/api{PROCEDURE}"), Some(response.as_bytes().to_vec()))
    }

    // The certificate of the server is valid for its name, localhost, and its IP address, 127.0.0.1
    #[test]
    fn call_https() {
        let with_length = reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        assert_call_tls(&with_length, "localhost", "hello");
        assert_call_tls(&with_length, "127.0.0.1", "hello");

        let chunked = reply("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\n\r\n");
        assert_call_tls(&chunked, "localhost", "hello");
    }

    // The cipher suites of TLS 1.3 and TLS 1.2 of the library (an rsnet test of its crypto provider)
    #[test]
    fn call_https_cipher_suites() {
        let response = reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        for suite in [
            crypto::TLS13_AES_128_GCM_SHA256,
            crypto::TLS13_CHACHA20_POLY1305_SHA256,
            crypto::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            crypto::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            let mock = MockServer::start_tls_with(vec![response.clone()], "server.pem", &[suite]);
            assert_eq!(call_tls_with(mock, "localhost", Some("ca.pem")).unwrap(), b"hello", "{suite:?}");
        }
    }

    // A server with an RSA certificate, signed by an RSA CA, over TLS 1.3 (PSS) and TLS 1.2 (ECDHE_RSA with PSS or
    // PKCS #1 v1.5), and a server with an ECDSA certificate signed by an RSA CA (an rsnet test of RSA)
    #[test]
    fn call_https_rsa() {
        let response = reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        for suite in [
            crypto::TLS13_AES_128_GCM_SHA256,
            crypto::TLS13_CHACHA20_POLY1305_SHA256,
            crypto::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            crypto::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ] {
            let mock = MockServer::start_tls_with(vec![response.clone()], "rsa_server.pem", &[suite]);
            assert_eq!(call_tls_with(mock, "localhost", Some("rsa_ca.pem")).unwrap(), b"hello", "{suite:?}");
        }

        let mock = MockServer::start_tls(vec![response.clone()], "ecdsa_rsa_ca.pem");
        assert_eq!(call_tls_with(mock, "127.0.0.1", Some("rsa_ca.pem")).unwrap(), b"hello");

        // The RSA CA does not sign the certificates of the ECDSA CA, nor the other way round
        let rejected = MockReply { rejected: true, ..response };
        let mock = MockServer::start_tls(vec![rejected.clone()], "rsa_server.pem");
        assert_eq!(call_tls_with(mock, "localhost", Some("ca.pem")), Err(Error::ControlServiceConnectFail));
        let mock = MockServer::start_tls(vec![rejected], "server.pem");
        assert_eq!(call_tls_with(mock, "localhost", Some("rsa_ca.pem")), Err(Error::ControlServiceConnectFail));
    }

    // A server whose certificate a CA of the client did not sign, or is for another name or IP address, is rejected
    #[test]
    fn call_https_rejects_server() {
        let rejected = MockReply { rejected: true, ..reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello") };
        let connect_fail = Err(Error::ControlServiceConnectFail);
        assert_eq!(call_tls(&rejected, "server.pem", "localhost", Some("other_ca.pem")), connect_fail);
        assert_eq!(call_tls(&rejected, "wrong_name.pem", "localhost", Some("ca.pem")), connect_fail);
        assert_eq!(call_tls(&rejected, "wrong_name.pem", "127.0.0.1", Some("ca.pem")), connect_fail);
    }

    // Without a file of CA certificates, those of SSL_CERT_FILE verify the server
    #[test]
    fn call_https_system_cas() {
        let accepted = reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
        let rejected = MockReply { rejected: true, ..accepted.clone() };
        let _lock = SSL_CERT_FILE.lock().unwrap_or_else(|e| e.into_inner());
        let previous = set_ssl_cert_file(Some(&tls_file("ca.pem")));
        let result = call_tls(&accepted, "server.pem", "localhost", None);
        set_ssl_cert_file(Some(&tls_file("other_ca.pem")));
        let other = call_tls(&rejected, "server.pem", "localhost", None);
        restore_ssl_cert_file(previous);
        assert_eq!(result.unwrap(), b"hello");
        assert_eq!(other, Err(Error::ControlServiceConnectFail));
    }

    // A server that keeps the TLS connection open after its response, which ends with its length or its last chunk
    #[test]
    fn call_https_connection_kept_open() {
        let with_length = MockReply { keep_open: true, ..reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello") };
        assert_call_tls(&with_length, "localhost", "hello");
        let chunked = MockReply {
            keep_open: true,
            ..reply("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
        };
        assert_call_tls(&chunked, "localhost", "hello");
    }

    // A body that ends with the connection is complete over TLS only with close_notify, as an attacker could otherwise
    // truncate it, while a body with a length does not need it
    #[test]
    fn call_https_close_notify() {
        let until_closed = reply("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello");
        assert_call_tls(&until_closed, "localhost", "hello");

        let truncated = MockReply { no_close_notify: true, ..until_closed };
        assert_eq!(
            call_tls(&truncated, "server.pem", "localhost", Some("ca.pem")),
            Err(Error::ControlServiceResponseInvalid)
        );

        let with_length = MockReply { no_close_notify: true, ..reply("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello") };
        assert_call_tls(&with_length, "localhost", "hello");
    }
}
