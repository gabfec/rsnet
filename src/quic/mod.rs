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

//! QUIC client connections over SCION with one bidirectional stream, the C API `scion/scion_quic.h` (feature `quic`).
//!
//! The connection is quinn-proto, a QUIC implementation without I/O, driven over a SCION UDP socket of this library.
//! TLS 1.3 is rustls with a crypto provider of RustCrypto crates, see [`crypto`]. QUIC packets are limited to 1200
//! bytes, which fits the MTU of any SCION path. The stream is opened by the client once the handshake is done; data
//! written before is queued.

pub use crate::crypto;
mod session;

use std::collections::VecDeque;
use std::io::{IoSlice, IoSliceMut};
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use quinn_proto::{
    ClientConfig, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, IdleTimeout, StreamId,
    TransportConfig, VarInt, WriteError,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::control_plane::network::Network;
use crate::control_plane::pki::cert::{Cert, pem_decode};
use crate::control_plane::policy::PathPolicy;
use crate::data_plane::socket::{Dest, Proto, SOCK_DGRAM, Socket};
use crate::error::{Error, Result};
use crate::ia::Ia;

// QUIC payload that fits any SCION path: the SCION and UDP headers take ~100 bytes of a 1280+ byte MTU.
const MAX_UDP_PAYLOAD: u16 = 1200;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
// Flow control windows. Small, as embedded devices have little RAM; the window grows only as the application reads.
const STREAM_WINDOW: u32 = 64 * 1024;
const CONN_WINDOW: u32 = 128 * 1024;

/// The configuration of a QUIC connection.
pub struct Config<'a> {
    /// The application protocol (ALPN), e.g. "mqtt". Required.
    pub alpn: &'a [u8],
    /// The server name sent in the TLS handshake (SNI). If `ca_pem` is set, the certificate of the server must be
    /// valid for this name.
    pub server_name: Option<&'a str>,
    /// The trusted CA certificates in PEM format. If `None`, the certificate of the server is NOT verified.
    pub ca_pem: Option<&'a [u8]>,
    /// The local address to bind to.
    pub local_addr: Option<SocketAddr>,
    /// The path policy of the underlying SCION socket.
    pub policy: Option<Box<dyn PathPolicy>>,
    /// Print the events of the QUIC connection to stderr.
    pub debug: bool,
}

/// Accepts any server, as csnet does without CA certificates.
#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self, _: &[u8], _: &CertificateDer<'_>, _: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto::signature_algorithms().supported_schemes()
    }
}

/// Verifies the chain of the server against the CA certificates. Without a server name, the name of the certificate
/// is not checked, as csnet does.
#[derive(Debug)]
struct CaVerifier {
    inner: Arc<WebPkiServerVerifier>,
    /// The CA certificates (DER)
    roots: Vec<CertificateDer<'static>>,
    check_name: bool,
}

impl CaVerifier {
    /// A server certificate that is one of the CA certificates (a self-signed certificate) is trusted as it is, as
    /// mbedTLS does: only its validity and name are checked. webpki rejects it when it is a CA (`CaUsedAsEndEntity`).
    fn verify_trusted(
        &self, end_entity: &CertificateDer<'_>, server_name: &ServerName<'_>, now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let cert = Cert::parse(end_entity).map_err(|_| rustls::CertificateError::BadEncoding)?;
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        if now < cert.not_before {
            return Err(rustls::CertificateError::NotValidYet.into());
        }
        if now > cert.not_after {
            return Err(rustls::CertificateError::Expired.into());
        }
        if self.check_name {
            let parsed = rustls::server::ParsedCertificate::try_from(end_entity)?;
            rustls::client::verify_server_name(&parsed, server_name)?;
        }
        Ok(ServerCertVerified::assertion())
    }
}

impl ServerCertVerifier for CaVerifier {
    fn verify_server_cert(
        &self, end_entity: &CertificateDer<'_>, intermediates: &[CertificateDer<'_>], server_name: &ServerName<'_>,
        ocsp: &[u8], now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        if self.roots.iter().any(|root| root.as_ref() == end_entity.as_ref()) {
            return self.verify_trusted(end_entity, server_name, now);
        }
        match self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now) {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. },
            )) if !self.check_name => Ok(ServerCertVerified::assertion()),
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

// Reads the certificates of a PEM file. Fails if there is none or one cannot be parsed.
fn ca_certs(pem: &[u8]) -> Option<Vec<CertificateDer<'static>>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = std::str::from_utf8(pem).ok()?;
    let mut certs = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let end = start + rest[start..].find(END)? + END.len();
        certs.push(CertificateDer::from(pem_decode(rest[start..end].as_bytes(), BEGIN, END)?));
        rest = &rest[end..];
    }
    (!certs.is_empty()).then_some(certs)
}

fn ca_verifier(pem: &[u8], check_name: bool, provider: Arc<rustls::crypto::CryptoProvider>) -> Result<CaVerifier> {
    let certs = ca_certs(pem).ok_or(Error::TlsSetupFail)?;
    let mut roots = RootCertStore::empty();
    for cert in &certs {
        roots.add(cert.clone()).map_err(|_| Error::TlsSetupFail)?;
    }
    let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|_| Error::TlsSetupFail)?;
    Ok(CaVerifier { inner, roots: certs, check_name })
}

fn tls_config(config: &Config<'_>) -> Result<rustls::ClientConfig> {
    let provider = Arc::new(crypto::provider());
    let verifier: Arc<dyn ServerCertVerifier> = match config.ca_pem {
        None => Arc::new(NoVerifier),
        Some(pem) => Arc::new(ca_verifier(pem, config.server_name.is_some(), provider.clone())?),
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| Error::TlsSetupFail)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![config.alpn.to_vec()];
    Ok(tls)
}

/// Starts the connection of quinn and boxes it. Out of line, so that the unboxed connection is only on its stack.
#[inline(never)]
fn start_connection(
    endpoint: &mut Endpoint, client: ClientConfig, addr: SocketAddr, server_name: &str,
) -> Result<(ConnectionHandle, Box<quinn_proto::Connection>)> {
    let (handle, conn) = endpoint.connect(Instant::now(), client, addr, server_name).map_err(|_| Error::TlsSetupFail)?;
    Ok((handle, Box::new(conn)))
}

fn transport_config() -> TransportConfig {
    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(IdleTimeout::try_from(IDLE_TIMEOUT).ok())
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONN_WINDOW))
        // the server does not open streams
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .initial_mtu(MAX_UDP_PAYLOAD)
        .min_mtu(MAX_UDP_PAYLOAD)
        .mtu_discovery_config(None)
        .datagram_receive_buffer_size(None);
    transport
}

/// A QUIC client connection over SCION with a single bidirectional stream.
pub struct Connection {
    socket: Socket,
    remote: SocketAddr,
    endpoint: Endpoint,
    handle: ConnectionHandle,
    /// Boxed: the state of quinn is about 6 KB, and every move of a `Connection` (out of `connect`, into the
    /// application's structures) took a copy of it on the stack, which embedded devices have little of.
    conn: Box<quinn_proto::Connection>,
    stream: Option<StreamId>,
    /// The data that was written and not handed to quinn yet
    pending: VecDeque<u8>,
    fin_requested: bool,
    fin_sent: bool,
    peer_fin: bool,
    established: bool,
    closed: bool,
    /// Why the connection closed
    error: Error,
    debug: bool,
    /// The buffer of the packets that are sent
    tx: Vec<u8>,
}

impl Connection {
    /// Starts a QUIC connection to a SCION address. The handshake continues while the connection is processed (see
    /// [`Connection::wait`] and [`Connection::process`]); data written before it completes is queued.
    pub fn connect(network: &Network, addr: SocketAddr, ia: Ia, config: Config<'_>) -> Result<Connection> {
        if config.alpn.is_empty() || config.alpn.len() > 255 {
            return Err(Error::TlsSetupFail);
        }
        let tls = tls_config(&config)?;

        let mut socket = Socket::new(network.local_addr_family().to_raw(), SOCK_DGRAM, Proto::Udp as i32, Some(network.clone()))?;
        if let Some(policy) = config.policy {
            socket.set_policy(policy)?;
        }
        if let Some(local) = config.local_addr {
            socket.bind(local)?;
        }
        socket.connect(addr, ia)?;

        let mut reset_key = [0u8; 32];
        if !crypto::random(&mut reset_key) {
            return Err(Error::TlsSetupFail);
        }
        let mut endpoint =
            Endpoint::new(Arc::new(EndpointConfig::new(Arc::new(session::ResetKey::new(&reset_key)))), None, false, None);
        let mut client = ClientConfig::new(Arc::new(session::ClientConfig::new(Arc::new(tls))));
        client.transport_config(Arc::new(transport_config()));
        // Without a server name, no SNI is sent: the address is the name of the server
        let server_name = config.server_name.map(str::to_owned).unwrap_or_else(|| addr.ip().to_string());
        let (handle, conn) = start_connection(&mut endpoint, client, addr, &server_name)?;

        let mut c = Connection {
            socket,
            remote: addr,
            endpoint,
            handle,
            conn,
            stream: None,
            pending: VecDeque::new(),
            fin_requested: false,
            fin_sent: false,
            peer_fin: false,
            established: false,
            closed: false,
            error: Error::QuicClosed,
            debug: config.debug,
            tx: Vec::with_capacity(usize::from(MAX_UDP_PAYLOAD)),
        };
        // Sends the Initial packet
        c.drive();
        if c.closed {
            return Err(c.error);
        }
        Ok(c)
    }

    fn mark_closed(&mut self, error: Error) {
        if !self.closed {
            self.closed = true;
            self.error = if self.established { error } else { Error::QuicHandshakeFail };
        }
    }

    fn send(&mut self, len: usize) {
        // A lost packet is recovered by QUIC, errors are not fatal here
        if self.debug {
            eprintln!("scion_quic: sending {len} bytes");
        }
        let data = [IoSlice::new(&self.tx[..len])];
        let _ = self.socket.send_msg_vectored(&data, Dest::Connected, Ia(0), None, 0);
    }

    /// Handles the events of the connection, hands the queued stream data (and the FIN) to quinn and sends the
    /// resulting packets.
    fn drive(&mut self) {
        loop {
            let mut progress = false;

            while let Some(event) = self.conn.poll() {
                if self.debug {
                    eprintln!("scion_quic: {event:?}");
                }
                match event {
                    Event::Connected => match self.conn.streams().open(Dir::Bi) {
                        Some(id) => {
                            self.stream = Some(id);
                            self.established = true;
                        }
                        None => {
                            self.conn.close(Instant::now(), VarInt::from_u32(0), Bytes::new());
                            self.mark_closed(Error::QuicClosed);
                        }
                    },
                    Event::ConnectionLost { .. } => self.mark_closed(Error::QuicClosed),
                    _ => {}
                }
                progress = true;
            }

            if !self.closed {
                if let Some(id) = self.stream {
                    while !self.pending.is_empty() {
                        let (front, _) = self.pending.as_slices();
                        match self.conn.send_stream(id).write(front) {
                            Ok(n) if n > 0 => {
                                self.pending.drain(..n);
                                progress = true;
                            }
                            Ok(_) | Err(WriteError::Blocked) => break,
                            Err(_) => {
                                self.pending.clear();
                                break;
                            }
                        }
                    }
                    if self.fin_requested && !self.fin_sent && self.pending.is_empty() {
                        let _ = self.conn.send_stream(id).finish();
                        self.fin_sent = true;
                        progress = true;
                    }
                }
            }

            // The connection keeps sending while it closes, e.g. the CONNECTION_CLOSE of a failed handshake
            self.tx.clear();
            while let Some(transmit) = self.conn.poll_transmit(Instant::now(), 1, &mut self.tx) {
                self.send(transmit.size);
                self.tx.clear();
                progress = true;
            }

            while let Some(event) = self.conn.poll_endpoint_events() {
                if let Some(event) = self.endpoint.handle_event(self.handle, event) {
                    self.conn.handle_event(event);
                }
                progress = true;
            }

            if !progress {
                return;
            }
        }
    }

    /// The file descriptor of the underlying socket, to wait for incoming packets.
    pub fn as_raw_fd(&self) -> RawFd {
        self.socket.as_raw_fd()
    }

    /// The time in milliseconds until [`Connection::process`] has to be called even if no packet arrived, 0 if now,
    /// `None` if no timer is pending.
    pub fn timeout_ms(&mut self) -> Option<i32> {
        if self.closed {
            return Some(0);
        }
        let expiry = self.conn.poll_timeout()?;
        let wait = expiry.saturating_duration_since(Instant::now());
        // Rounded up, so that the timer has expired after the wait
        Some(((wait.as_nanos() + 999_999) / 1_000_000).min(i32::MAX as u128) as i32)
    }

    /// Receives the pending packets, handles the timers and sends what is due (data, acknowledgements,
    /// retransmissions). Does not block. Fails once the connection is closed.
    pub fn process(&mut self) -> Result<()> {
        if self.closed {
            return Err(self.error);
        }
        let mut buf = [0u8; 2048];
        let local_ip = self.socket.local_addr().ok().map(|a| a.ip());
        loop {
            let mut bufs = [IoSliceMut::new(&mut buf)];
            // A packet that the library cannot decode is skipped by the socket, any error ends the loop
            let Ok(msg) = self.socket.recv_msg(&mut bufs, None, libc::MSG_DONTWAIT, None) else {
                break;
            };
            if self.debug {
                eprintln!("scion_quic: received {} bytes", msg.len);
            }
            let data = BytesMut::from(&buf[..msg.len]);
            let mut response = Vec::new();
            match self.endpoint.handle(Instant::now(), self.remote, local_ip, None, data, &mut response) {
                Some(DatagramEvent::ConnectionEvent(handle, event)) if handle == self.handle => {
                    self.conn.handle_event(event);
                }
                Some(DatagramEvent::Response(transmit)) => {
                    let data = [IoSlice::new(&response[..transmit.size])];
                    let _ = self.socket.send_msg_vectored(&data, Dest::Connected, Ia(0), None, 0);
                }
                _ => {}
            }
        }
        if self.conn.poll_timeout().is_some_and(|t| t <= Instant::now()) {
            self.conn.handle_timeout(Instant::now());
        }
        self.drive();
        if self.closed { Err(self.error) } else { Ok(()) }
    }

    /// Waits for packets or the next timer, at most `timeout_ms` (-1 for no limit), and processes the connection.
    pub fn wait(&mut self, timeout_ms: i32) -> Result<()> {
        if self.closed {
            return Err(self.error);
        }
        let mut wait = self.timeout_ms().unwrap_or(-1);
        if wait < 0 || (timeout_ms >= 0 && timeout_ms < wait) {
            wait = timeout_ms;
        }
        let mut pfd = libc::pollfd { fd: self.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: pfd is a valid pollfd.
        unsafe { libc::poll(&mut pfd, 1, wait) };
        self.process()
    }

    /// Whether the handshake completed and the stream is open.
    pub fn is_established(&self) -> bool {
        self.established && !self.closed
    }

    /// Queues data on the stream and sends as much as flow control allows. The data is copied. Returns its length.
    pub fn write(&mut self, data: &[u8]) -> Result<usize> {
        if self.closed {
            return Err(self.error);
        }
        if self.fin_requested {
            return Err(Error::Generic);
        }
        self.pending.extend(data);
        self.drive();
        if self.closed { Err(self.error) } else { Ok(data.len()) }
    }

    /// Finishes the sending side of the stream (FIN) after the queued data.
    pub fn shutdown(&mut self) -> Result<()> {
        if self.closed {
            return Err(self.error);
        }
        self.fin_requested = true;
        self.drive();
        if self.closed { Err(self.error) } else { Ok(()) }
    }

    /// Reads received stream data. Does not block. Returns the number of bytes read, 0 if the server finished its
    /// side of the stream and all data was read, [`Error::WouldBlock`] if no data is available yet, or another error
    /// if the connection failed.
    pub fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.peer_fin {
            return Ok(0);
        }
        let not_ready = |c: &Connection| if c.closed { Err(c.error) } else { Err(Error::WouldBlock) };
        let Some(id) = self.stream else {
            return not_ready(self);
        };
        if self.closed {
            return Err(self.error);
        }

        let mut len = 0;
        let mut recv = self.conn.recv_stream(id);
        let Ok(mut chunks) = recv.read(true) else {
            return not_ready(self);
        };
        let mut failed = false;
        while len < buf.len() {
            match chunks.next(buf.len() - len) {
                Ok(Some(chunk)) => {
                    buf[len..len + chunk.bytes.len()].copy_from_slice(&chunk.bytes);
                    len += chunk.bytes.len();
                }
                Ok(None) => {
                    // The server finished the stream: the data before is returned now, the end with the next read
                    self.peer_fin = true;
                    break;
                }
                Err(quinn_proto::ReadError::Blocked) => break,
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        // The data left the buffer: let the server send more
        let _ = chunks.finalize();
        self.drive();

        if len > 0 {
            return Ok(len);
        }
        if self.peer_fin {
            return Ok(0);
        }
        if failed {
            self.mark_closed(Error::QuicClosed);
        }
        not_ready(self)
    }

    /// Closes the connection: sends a CONNECTION_CLOSE, unless it is closed already.
    pub fn close(mut self) {
        if !self.closed {
            self.drive();
            self.conn.close(Instant::now(), VarInt::from_u32(0), Bytes::new());
            self.closed = true;
            self.tx.clear();
            while let Some(transmit) = self.conn.poll_transmit(Instant::now(), 1, &mut self.tx) {
                self.send(transmit.size);
                self.tx.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn testdata(name: &str) -> Vec<u8> {
        std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata/tls").join(name)).unwrap()
    }

    fn verify(ca: &str, cert: &str, name: &str, check_name: bool, now: UnixTime)
              -> std::result::Result<ServerCertVerified, rustls::Error> {
        let verifier = ca_verifier(&testdata(ca), check_name, Arc::new(crypto::provider())).unwrap();
        let cert = ca_certs(&testdata(cert)).unwrap().remove(0);
        verifier.verify_server_cert(&cert, &[], &ServerName::try_from(name.to_owned()).unwrap(), &[], now)
    }

    #[test]
    fn a_trusted_self_signed_ca_is_accepted_as_the_server_certificate() {
        let now = UnixTime::now();
        assert!(verify("self_signed_ca.pem", "self_signed_ca.pem", "quic.test", true, now).is_ok());
        // the name is still checked
        assert!(matches!(
            verify("self_signed_ca.pem", "self_signed_ca.pem", "other.test", true, now),
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName | rustls::CertificateError::NotValidForNameContext { .. }
            ))
        ));
        assert!(verify("self_signed_ca.pem", "self_signed_ca.pem", "other.test", false, now).is_ok());
        // and so is the time
        let later = UnixTime::since_unix_epoch(Duration::from_secs(200 * 365 * 24 * 3600));
        assert!(matches!(
            verify("self_signed_ca.pem", "self_signed_ca.pem", "quic.test", true, later),
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired))
        ));
        // a CA that is not trusted is still rejected
        assert!(verify("ca.pem", "self_signed_ca.pem", "quic.test", true, now).is_err());
    }

    #[test]
    fn a_server_certificate_is_verified_through_its_ca() {
        let now = UnixTime::now();
        assert!(verify("ca.pem", "server.pem", "quic.test", true, now).is_ok());
        assert!(verify("other_ca.pem", "server.pem", "quic.test", true, now).is_err());
    }
}
