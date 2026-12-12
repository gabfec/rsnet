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

//! A client of unary [ConnectRPC](https://connectrpc.com/docs/protocol) calls over HTTP/1.1, and over TLS for an
//! https URL (feature `https`), like `connectrpc.c` of csnet.
//!
//! The URLs and the responses are handled as bytes, as csnet handles them as C strings. The sockets block, and time
//! out after 10 s, as csnet's do.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(feature = "https")]
use std::sync::Arc;
use std::time::Duration;

use crate::error::{Error, Result};

const HTTP_PORT: u16 = 80;
const HTTPS_PORT: u16 = 443;
const MAX_HOST_LEN: usize = 255;
/// The timeout of the connection, and of each send and receive of a call, like the SO_RCVTIMEO and SO_SNDTIMEO of
/// csnet (TIMEOUT_SECONDS).
const TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_RESPONSE_SIZE: usize = 4096;
const MAX_RESPONSE_SIZE: usize = 16 * 1024 * 1024;

/// The address of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// A TCP address.
    Tcp(SocketAddr),
}

/// A server of unary ConnectRPC calls over HTTP/1.1.
#[derive(Clone, Debug)]
pub struct Server {
    /// The addresses of the host, which a call tries in order.
    pub addrs: Vec<Address>,
    /// The value of the Host header.
    pub host: Vec<u8>,
    /// The prefix of the path of each procedure, without a trailing slash.
    pub path_prefix: Vec<u8>,
    /// The TLS configuration of an https URL, with its trust anchors, or `None`.
    #[cfg(feature = "https")]
    pub tls: Option<Arc<rustls::ClientConfig>>,
    /// The name or IP address that the certificate of an https server is verified for, or `None`.
    pub tls_name: Option<String>,
}

/// Parses a port of 1 to 5 digits, from 1 to 65535.
fn parse_port(s: &[u8]) -> Option<u16> {
    if s.is_empty() || s.len() > "65535".len() || !s.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = s.iter().fold(0u32, |value, &c| value * 10 + u32::from(c - b'0'));
    u16::try_from(value).ok().filter(|&port| port != 0)
}

/// Looks up the addresses of `<host>[:<port>]`, see [`parse_address`].
///
/// A host in brackets is an IPv6 address, and a host that is not a name is an IPv4 address, which does not parse
/// with [`Error::AddrInvalid`]. A failed lookup of a name is [`Error::ControlServiceConnectFail`]: a name that cannot
/// be looked up now is not invalid, as it might resolve later. csnet reports `EAI_MEMORY` as [`Error::MemAllocFail`],
/// which the standard library does not tell apart.
fn lookup(s: &[u8], allow_names: bool, default_port: u16) -> Result<Vec<SocketAddr>> {
    let invalid = Error::AddrInvalid;

    // The host is either an IPv6 address in brackets, or ends at the colon before the port
    let bracketed = s.first() == Some(&b'[');
    let (host, port) = if bracketed {
        let end = s.iter().position(|&c| c == b']').ok_or(invalid)?;
        let port = match s[end + 1..].split_first() {
            None => None,
            Some((b':', port)) => Some(port),
            Some(_) => return Err(invalid),
        };
        (&s[1..end], port)
    } else {
        // An IPv6 address without brackets has several colons, and is not valid, as its port is ambiguous
        match s.iter().position(|&c| c == b':') {
            Some(colon) => (&s[..colon], Some(&s[colon + 1..])),
            None => (s, None),
        }
    };

    let port = match port {
        None if allow_names => default_port,
        None => return Err(invalid),
        Some(port) => parse_port(port).ok_or(invalid)?,
    };
    if host.is_empty() || host.len() > MAX_HOST_LEN {
        return Err(invalid);
    }

    if bracketed || !allow_names {
        let host = std::str::from_utf8(host).map_err(|_| invalid)?;
        let ip: IpAddr = if bracketed {
            IpAddr::V6(host.parse().map_err(|_| invalid)?)
        } else {
            IpAddr::V4(host.parse().map_err(|_| invalid)?)
        };
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    // A name that is not UTF-8 has no address
    let host = std::str::from_utf8(host).map_err(|_| Error::ControlServiceConnectFail)?;
    let addrs: Vec<SocketAddr> =
        (host, port).to_socket_addrs().map_err(|_| Error::ControlServiceConnectFail)?.collect();
    // getaddrinfo() has at least one address, or fails with EAI_NONAME
    if addrs.is_empty() {
        return Err(Error::ControlServiceConnectFail);
    }
    Ok(addrs)
}

/// Parses an address of the form `<host>:<port>`, where the host is an IPv4 address or an IPv6 address in brackets,
/// and the port has 1 to 5 digits, from 1 to 65535. If names are allowed, the host may also be a name, and the port
/// may be left out to use a default port. Returns [`Error::AddrInvalid`] if the address is invalid, and
/// [`Error::ControlServiceConnectFail`] if the name has no address or cannot be looked up.
pub fn parse_address(s: &[u8], allow_names: bool, default_port: u16) -> Result<SocketAddr> {
    Ok(lookup(s, allow_names, default_port)?[0])
}

/// Whether a part of an http URL can be sent as it is, in the request line or the Host header: the library does not
/// support a query, a fragment or user information, and the characters of a URL are visible and not spaces.
fn is_valid_url_part(s: &[u8], authority: bool) -> bool {
    s.iter().all(|&c| c > b' ' && c != 0x7f && c != b'?' && c != b'#' && !(authority && c == b'@'))
}

/// Whether a byte string starts with a prefix.
fn starts_with(s: &[u8], prefix: &str) -> bool {
    s.starts_with(prefix.as_bytes())
}

impl Server {
    /// Sets up a server from a URL of the form `https://<host>[:<port>][/<prefix>]` or
    /// `http://<host>[:<port>][/<prefix>]`. The host is an IP address, an IPv6 address in brackets, or a name, which is
    /// looked up, and the URL has no user information, query or fragment, and no spaces or control characters. The calls to an https server use TLS 1.2 or 1.3, and verify the certificate of the server for its
    /// host with the CA certificates of a PEM file, or with those of the system if the file is `None`, see
    /// [`super::tls::client_config`]. The file is not used for other URLs.
    ///
    /// Returns [`Error::AddrInvalid`] for an invalid URL, [`Error::ControlServiceConnectFail`] if the name has no
    /// address or cannot be looked up, [`Error::FileNotFound`] if the CA certificates cannot be read,
    /// [`Error::TlsSetupFail`] if they are invalid, and [`Error::NotSupported`] for an https URL without the feature
    /// `https`.
    pub fn new(url: &[u8], ca_file: Option<&std::path::Path>) -> Result<Server> {
        let https = starts_with(url, "https://");

        let Some(rest) = url.strip_prefix(if https { &b"https://"[..] } else { &b"http://"[..] }) else {
            return Err(Error::AddrInvalid);
        };
        let slash = rest.iter().position(|&c| c == b'/').unwrap_or(rest.len());
        let (authority, prefix) = rest.split_at(slash);
        if !is_valid_url_part(authority, true) || !is_valid_url_part(prefix, false) {
            return Err(Error::AddrInvalid);
        }
        // All the addresses of the host
        let addrs = lookup(authority, true, if https { HTTPS_PORT } else { HTTP_PORT })?
            .into_iter()
            .map(Address::Tcp)
            .collect();

        // The certificate of an https server is verified for the host of the URL, an IP address without its brackets
        // or a name
        let tls_name = https.then(|| {
            let host = match authority.strip_prefix(b"[") {
                Some(rest) => &rest[..rest.iter().position(|&c| c == b']').unwrap_or(rest.len())],
                None => &authority[..authority.iter().position(|&c| c == b':').unwrap_or(authority.len())],
            };
            String::from_utf8_lossy(host).into_owned()
        });
        #[cfg(feature = "https")]
        let tls = if https { Some(super::tls::client_config(ca_file)?) } else { None };
        #[cfg(not(feature = "https"))]
        {
            let _ = ca_file;
            if https {
                return Err(Error::NotSupported);
            }
        }

        // The prefix of the paths, without a trailing slash
        let mut prefix_len = prefix.len();
        while prefix_len > 0 && prefix[prefix_len - 1] == b'/' {
            prefix_len -= 1;
        }
        Ok(Server {
            addrs,
            host: authority.to_vec(),
            path_prefix: prefix[..prefix_len].to_vec(),
            #[cfg(feature = "https")]
            tls,
            tls_name,
        })
    }
}

/// A connection to a server over TCP.
pub(super) enum Stream {
    Tcp(TcpStream),
}

impl Stream {
    /// Connects to an address with a blocking socket, whose sends and receives time out after [`TIMEOUT`]. A TCP
    /// connection times out after [`TIMEOUT`] too, as csnet's connect() does with SO_SNDTIMEO on Linux.
    fn connect(addr: &Address) -> Option<Stream> {
        let stream = match addr {
            Address::Tcp(addr) => Stream::Tcp(TcpStream::connect_timeout(addr, TIMEOUT).ok()?),
        };
        // As in csnet, a socket without the timeouts is still used
        let _ = match &stream {
            Stream::Tcp(s) => s.set_read_timeout(Some(TIMEOUT)).and_then(|()| s.set_write_timeout(Some(TIMEOUT))),
        };
        Some(stream)
    }

    /// Makes the socket non-blocking.
    #[cfg(feature = "https")]
    pub(super) fn set_nonblocking(&self) -> std::io::Result<()> {
        match self {
            Stream::Tcp(s) => s.set_nonblocking(true),
        }
    }

    /// Sends all of a buffer. An interrupted send is retried, and one that times out fails.
    fn send_all(&mut self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            match self.write(buf) {
                Ok(0) => return Err(Error::ControlServiceRequestFail),
                Ok(n) => buf = &buf[n..],
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Error::ControlServiceRequestFail),
            }
        }
        Ok(())
    }
}

/// Connects to the first address of a server that accepts the connection.
fn connect_to_server(server: &Server) -> Option<Stream> {
    server.addrs.iter().find_map(Stream::connect)
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Finds a byte string in a buffer.
fn find(buf: &[u8], needle: &[u8]) -> Option<usize> {
    buf.windows(needle.len()).position(|w| w == needle)
}

/// Parses an unsigned number at the start of a string like `strtoull()` of C, which csnet uses: after white space and
/// a sign, the digits of the base, and with base 16 a `0x` prefix. A negative number wraps around, and one that does
/// not fit is `u64::MAX`. Returns the number and the length that it takes, 0 if the string has no digits.
fn strtoull(s: &[u8], base: u32) -> (u64, usize) {
    let mut i = s.iter().take_while(|c| matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')).count();
    let negative = s.get(i) == Some(&b'-');
    if matches!(s.get(i), Some(b'+' | b'-')) {
        i += 1;
    }
    let digit = |i: usize| s.get(i).and_then(|&c| (c as char).to_digit(base));
    if base == 16 && s.get(i) == Some(&b'0') && matches!(s.get(i + 1), Some(b'x' | b'X')) && digit(i + 2).is_some() {
        i += 2;
    }
    let start = i;
    let mut value: Option<u64> = Some(0);
    while let Some(d) = digit(i) {
        value = value.and_then(|v| v.checked_mul(u64::from(base))).and_then(|v| v.checked_add(u64::from(d)));
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    let value = match value {
        None => u64::MAX,
        Some(v) if negative => v.wrapping_neg(),
        Some(v) => v,
    };
    (value, i)
}

/// What has been received of a response: complete with its body, or not yet.
#[derive(Debug, PartialEq, Eq)]
enum Parsed {
    Complete(Vec<u8>),
    Incomplete,
}

/// Walks the chunks of a body with the chunked transfer coding, see RFC 9112, section 7.1, and decodes them, like
/// `walk_chunks()` of csnet. Returns the decoded body once the last chunk and the trailer section are complete.
fn walk_chunks(body: &[u8]) -> Result<Parsed> {
    let mut decoded = Vec::new();
    let mut read = 0;
    loop {
        let (chunk_size, size_len) = strtoull(&body[read..], 16);
        let size_end = read + size_len;
        let Some(line_len) = find(&body[size_end..], b"\r\n") else {
            return Ok(Parsed::Incomplete);
        };
        if size_end == read {
            return Err(Error::ControlServiceResponseInvalid);
        }
        read = size_end + line_len + 2;
        let remaining = &body[read..];
        if chunk_size == 0 {
            // The trailer section ends with an empty line
            if !remaining.starts_with(b"\r\n") && find(remaining, b"\r\n\r\n").is_none() {
                return Ok(Parsed::Incomplete);
            }
            return Ok(Parsed::Complete(decoded));
        }
        if chunk_size > remaining.len() as u64 || remaining.len() - chunk_size as usize <= 1 {
            return Ok(Parsed::Incomplete);
        }
        let chunk_size = chunk_size as usize;
        if &remaining[chunk_size..chunk_size + 2] != b"\r\n" {
            return Err(Error::ControlServiceResponseInvalid);
        }
        decoded.extend_from_slice(&remaining[..chunk_size]);
        read += chunk_size + 2;
    }
}

/// Finds the body of an HTTP response with the status code 200, see RFC 9112, in what has been received of it, like
/// `parse_response()` of csnet. The response is complete at its Content-Length or last chunk, or else when the server
/// closes the connection.
///
/// As in csnet, the parser is lenient: the status code is the 3 bytes after `HTTP/1.x `, Content-Length is a number of
/// `strtoull()` followed by spaces or tabs only, the last one counts, and any Transfer-Encoding that contains
/// `chunked` is chunked, which overrides Content-Length.
fn parse_response(response: &[u8], closed: bool) -> Result<Parsed> {
    let Some(headers_end) = find(response, b"\r\n\r\n") else {
        if !closed {
            return Ok(Parsed::Incomplete);
        }
        return Err(if response.is_empty() {
            Error::ControlServiceRequestFail
        } else {
            Error::ControlServiceResponseInvalid
        });
    };
    if response.len() < "HTTP/1.1 200".len() || !starts_with(response, "HTTP/1.") {
        return Err(Error::ControlServiceResponseInvalid);
    }

    // ConnectRPC answers a failed call with another status code and a JSON body that describes the error
    if &response["HTTP/1.1 ".len()..][..3] != b"200" {
        return Err(Error::ControlServiceError);
    }

    let mut chunked = false;
    let mut content_length = None;
    let mut line = find(response, b"\r\n").unwrap_or(headers_end) + 2;
    while line < headers_end {
        let line_end = line + find(&response[line..headers_end + 2], b"\r\n").unwrap_or(headers_end - line);
        let header = &response[line..line_end];
        let content_length_name = b"content-length:";
        let transfer_encoding_name = b"transfer-encoding:";
        if header.len() > content_length_name.len()
            && header[..content_length_name.len()].eq_ignore_ascii_case(content_length_name)
        {
            let number = line + content_length_name.len();
            let (value, value_len) = strtoull(&response[number..], 10);
            content_length = Some(value);
            let mut number_end = number + value_len;
            while number_end < line_end && matches!(response[number_end], b' ' | b'\t') {
                number_end += 1;
            }
            if number_end != line_end {
                return Err(Error::ControlServiceResponseInvalid);
            }
        } else if header.len() > transfer_encoding_name.len()
            && header[..transfer_encoding_name.len()].eq_ignore_ascii_case(transfer_encoding_name)
        {
            chunked |= header[transfer_encoding_name.len()..].windows(7).any(|w| w.eq_ignore_ascii_case(b"chunked"));
        }
        line = line_end + 2;
    }

    let body = &response[headers_end + 4..];
    if chunked {
        return match walk_chunks(body)? {
            Parsed::Incomplete if closed => Err(Error::ControlServiceResponseInvalid),
            parsed => Ok(parsed),
        };
    }
    if let Some(content_length) = content_length {
        if content_length > body.len() as u64 {
            return if closed { Err(Error::ControlServiceResponseInvalid) } else { Ok(Parsed::Incomplete) };
        }
        return Ok(Parsed::Complete(body[..content_length as usize].to_vec()));
    }
    if !closed {
        return Ok(Parsed::Incomplete);
    }
    Ok(Parsed::Complete(body.to_vec()))
}

/// Receives a response until it is complete, which a server that keeps the connection open does not tell otherwise,
/// and returns its body. The response is parsed again after each receive, as csnet does.
fn receive_response(conn: &mut Connection) -> Result<Vec<u8>> {
    let mut response = Vec::with_capacity(INITIAL_RESPONSE_SIZE);
    let mut chunk = [0u8; INITIAL_RESPONSE_SIZE];
    loop {
        // csnet keeps a byte of its buffer for a terminating 0
        let space = MAX_RESPONSE_SIZE - 1 - response.len();
        if space == 0 {
            return Err(Error::ControlServiceResponseInvalid);
        }
        let (received, truncated) = conn.receive(&mut chunk[..space.min(INITIAL_RESPONSE_SIZE)])?;
        response.extend_from_slice(&chunk[..received]);
        // A body that ends with the connection is not complete without close_notify over TLS
        match parse_response(&response, received == 0 && !truncated)? {
            Parsed::Complete(body) => return Ok(body),
            Parsed::Incomplete if truncated => return Err(Error::ControlServiceResponseInvalid),
            Parsed::Incomplete => {}
        }
    }
}

/// Calls a procedure, for example `/scion.endhost.v1.UnderlayService/ListUnderlays`, with a request message, at the
/// first address of the server that accepts the connection. Returns the message of the response, or
/// [`Error::ControlServiceConnectFail`] if no address accepts the connection, or if the TLS handshake with an https
/// server fails, for example as its certificate cannot be verified. The connection, and each send and receive, time
/// out after 10 s, as the sockets of csnet do. The response ends with its Content-Length or its last chunk, or else
/// when the server closes the connection, and has to follow RFC 9112.
pub fn call(server: &Server, procedure: &str, request: &[u8]) -> Result<Vec<u8>> {
    let mut header = Vec::new();
    header.extend_from_slice(b"POST ");
    header.extend_from_slice(&server.path_prefix);
    header.extend_from_slice(procedure.as_bytes());
    header.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    header.extend_from_slice(&server.host);
    header.extend_from_slice(
        format!(
            "\r\nContent-Type: application/proto\r\nContent-Length: {}\r\nConnect-Protocol-Version: 1\r\n\
             Connection: close\r\n\r\n",
            request.len()
        )
        .as_bytes(),
    );

    let stream = connect_to_server(server).ok_or(Error::ControlServiceConnectFail)?;
    let mut conn = match (&server.tls_name, server_tls(server)) {
        #[cfg(feature = "https")]
        (Some(name), Some(config)) => {
            Connection::Tls(Box::new(super::tls::TlsStream::handshake(stream, config, name)?))
        }
        _ => Connection::Plain(stream),
    };
    let result = conn.send_all(&header).and_then(|()| conn.send_all(request));
    let result = result.and_then(|()| receive_response(&mut conn));
    conn.close();
    result
}

/// The TLS configuration of an https server.
#[cfg(feature = "https")]
fn server_tls(server: &Server) -> Option<&Arc<rustls::ClientConfig>> {
    server.tls.as_ref()
}

#[cfg(not(feature = "https"))]
fn server_tls(_: &Server) -> Option<()> {
    None
}

/// A connection to a server, over TLS for an https server.
enum Connection {
    Plain(Stream),
    #[cfg(feature = "https")]
    Tls(Box<super::tls::TlsStream>),
}

impl Connection {
    fn send_all(&mut self, buf: &[u8]) -> Result<()> {
        match self {
            Connection::Plain(stream) => stream.send_all(buf),
            #[cfg(feature = "https")]
            Connection::Tls(tls) => tls.send_all(buf),
        }
    }

    /// Receives some bytes. Returns their number, 0 once the server has closed the connection, and whether a TLS
    /// connection was closed without close_notify. An interrupted receive is retried, and one that times out fails.
    fn receive(&mut self, buf: &mut [u8]) -> Result<(usize, bool)> {
        match self {
            Connection::Plain(stream) => loop {
                match stream.read(buf) {
                    Ok(n) => return Ok((n, false)),
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(_) => return Err(Error::ControlServiceRequestFail),
                }
            },
            #[cfg(feature = "https")]
            Connection::Tls(tls) => tls.receive(buf),
        }
    }

    /// Ends a TLS connection with close_notify, best effort.
    fn close(&mut self) {
        #[cfg(feature = "https")]
        if let Connection::Tls(tls) = self {
            tls.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;
    use crate::control_plane::endhost_api::mock_server::{MockReply, MockServer};

    const PROCEDURE: &str = "/scion.endhost.v1.UnderlayService/ListUnderlays";

    fn server(url: &str) -> Result<Server> {
        Server::new(url.as_bytes(), None)
    }

    #[test]
    fn server_init_ipv4_with_prefix() {
        let server = server("http://10.0.0.1:8080/endhost/").unwrap();
        assert_eq!(server.addrs, [Address::Tcp("10.0.0.1:8080".parse().unwrap())]);
        assert_eq!(server.host, b"10.0.0.1:8080");
        assert_eq!(server.path_prefix, b"/endhost");
    }

    #[test]
    fn server_init_ipv6_default_port() {
        let server = server("http://[::1]").unwrap();
        assert_eq!(server.addrs, [Address::Tcp("[::1]:80".parse().unwrap())]);
        assert_eq!(server.host, b"[::1]");
        assert_eq!(server.path_prefix, b"");
    }

    #[test]
    fn server_init_invalid_urls() {
        // Unix sockets are not supported
        for url in ["ftp://10.0.0.1", "http://10.0.0.1:65536", "http://[::1", "http://", "unix:/run/scion/endhost.sock"] {
            assert_eq!(server(url).unwrap_err(), Error::AddrInvalid, "{url}");
        }
    }

    // A URL without a query, a fragment, user information, spaces or control characters, which the request would
    // contain
    #[test]
    fn server_init_invalid_characters() {
        let invalid = [
            "http://10.0.0.1/api?x=1",
            "http://10.0.0.1/api#f",
            "http://10.0.0.1/a b",
            "http://10.0.0.1/a\tb",
            "http://10.0.0.1/a\r\nX-Injected: 1",
            "http://10.0.0.1/a\x7f",
            "http://10.0.0.1:80?x=1",
            "http://10.0.0.1:80#f",
            "http://user@10.0.0.1:80",
            "http://csnet.invalid?x=1",
            "http://csnet.invalid#f",
            "http://csnet .invalid",
            "http://csnet.invalid\r\nX-Injected: 1",
        ];
        for url in invalid {
            assert_eq!(server(url).unwrap_err(), Error::AddrInvalid, "{url:?}");
        }
    }

    // A name that cannot be looked up is a valid address of a server that cannot be reached, for now
    #[test]
    fn server_init_unknown_name() {
        // The top-level domain invalid has no names, see RFC 2606
        assert_eq!(server("http://csnet.invalid:8080").unwrap_err(), Error::ControlServiceConnectFail);
        assert_eq!(
            crate::control_plane::topology::Topology::from_endhost_api("http://csnet.invalid", None).unwrap_err(),
            Error::ControlServiceConnectFail
        );
    }

    // The routers of the endhost API have addresses with an IP and a port
    #[test]
    fn parse_router_addresses() {
        let addr = parse_address(b"192.0.2.1:30042", false, 0).unwrap();
        assert_eq!(addr, "192.0.2.1:30042".parse().unwrap());
        let addr = parse_address(b"[2001:db8::1]:31000", false, 0).unwrap();
        assert_eq!(addr, "[2001:db8::1]:31000".parse().unwrap());

        assert_eq!(parse_address(b"router:30042", false, 0).unwrap_err(), Error::AddrInvalid);
        assert_eq!(parse_address(b"192.0.2.1", false, 0).unwrap_err(), Error::AddrInvalid);
    }

    // A port has 1 to 5 digits, and an IPv6 address is in brackets, an IPv4 address not
    #[test]
    fn parse_invalid_router_addresses() {
        let invalid = [
            "192.0.2.1:0",
            "192.0.2.1:-0",
            "192.0.2.1:+80",
            "192.0.2.1: 80",
            "192.0.2.1:80 ",
            "192.0.2.1:65536",
            "192.0.2.1:000080",
            "192.0.2.1:",
            "[192.0.2.1]:80",
            "::1:80",
            "2001:db8::1:30042",
            "[2001:db8::1]",
            "[2001:db8::1]:",
            "[2001:db8::1]x80",
            "[2001:db8::1]:0",
        ];
        for addr in invalid {
            assert_eq!(parse_address(addr.as_bytes(), false, 0).unwrap_err(), Error::AddrInvalid, "{addr}");
        }

        assert_eq!(parse_address(b"192.0.2.1:65535", false, 0).unwrap().port(), 65535);
        assert_eq!(parse_address(b"192.0.2.1:0080", false, 0).unwrap().port(), 80);

        for url in ["http://10.0.0.1:0", "http://::1", "http://[10.0.0.1]:80"] {
            assert_eq!(server(url).unwrap_err(), Error::AddrInvalid, "{url}");
        }
    }

    // Calls the procedure on a mock server that answers with a response, and keeps the connection open if it should,
    // and checks the result
    fn assert_call_keep_open(response: Option<&str>, keep_open: bool, expected: Result<&str>) {
        let path = format!("/api{PROCEDURE}");
        let request = [0x08, 0x01];
        let reply = MockReply {
            request: Some(request.to_vec()),
            keep_open,
            ..MockReply::new(&path, response.map(|r| r.as_bytes().to_vec()))
        };
        let mock = MockServer::start(vec![reply]);

        let server = server(&mock.url).unwrap();
        let result = call(&server, PROCEDURE, &request);
        mock.stop();

        assert_eq!(result, expected.map(|m| m.as_bytes().to_vec()), "{response:?}");
    }

    fn assert_call(response: Option<&str>, expected: Result<&str>) {
        assert_call_keep_open(response, false, expected);
    }

    #[test]
    fn call_content_length() {
        assert_call(Some("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello"), Ok("hello"));
    }

    #[test]
    fn call_chunked() {
        assert_call(
            Some("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n"),
            Ok("hello"),
        );
    }

    #[test]
    fn call_until_closed() {
        assert_call(Some("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello"), Ok("hello"));
    }

    #[test]
    fn call_error_status() {
        assert_call(
            Some(
                "HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n\
                 {\"code\":\"unimplemented\"}",
            ),
            Err(Error::ControlServiceError),
        );
    }

    #[test]
    fn call_invalid_responses() {
        let invalid = Err(Error::ControlServiceResponseInvalid);
        assert_call(Some("this is not http, it is some plain text of a server"), invalid);
        assert_call(Some("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello"), invalid);
        assert_call(Some("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n"), invalid);
    }

    // A server that keeps the connection open after its response, which ends with its length or its last chunk
    #[test]
    fn call_connection_kept_open() {
        assert_call_keep_open(Some("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"), true, Ok("hello"));
        assert_call_keep_open(Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"), true, Ok(""));
        assert_call_keep_open(
            Some("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
            true,
            Ok("hello"),
        );
        assert_call_keep_open(
            Some("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2\r\nlo\r\n0\r\nTrailer: 1\r\n\r\n"),
            true,
            Ok("hello"),
        );
        assert_call_keep_open(
            Some("HTTP/1.1 501 Not Implemented\r\nContent-Length: 24\r\n\r\n{\"code\":\"unimplemented\"}"),
            true,
            Err(Error::ControlServiceError),
        );
    }

    // The responses that csnet's parse_response() accepts and rejects once the server has closed the connection, which
    // is lenient where a strict parser of RFC 9112 is not (an rsnet test of the port of the parser)
    #[test]
    fn parse_responses_like_csnet() {
        let parse = |response: &str| match parse_response(response.as_bytes(), true) {
            Ok(Parsed::Complete(body)) => Ok(String::from_utf8(body).unwrap()),
            Ok(Parsed::Incomplete) => panic!("{response:?} is complete once the connection is closed"),
            Err(e) => Err(e),
        };
        let ok = |body: &str| Ok(body.to_string());
        let invalid = Err(Error::ControlServiceResponseInvalid);
        let error = Err(Error::ControlServiceError);
        let cases = [
            // The status code is the 3 bytes after "HTTP/1.x "
            ("HTTP/1.1 200\r\nContent-Length: 5\r\n\r\nhello", ok("hello")),
            ("HTTP/1.0 200 OK\r\nContent-Length: 5\r\n\r\nhello", ok("hello")),
            ("HTTP/1.9 200 OK\r\nContent-Length: 5\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 2000 OK\r\nContent-Length: 5\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 200OK\r\nContent-Length: 5\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 20 OK\r\nContent-Length: 5\r\n\r\nhello", error.clone()),
            ("HTTP/1.1  200 OK\r\nContent-Length: 5\r\n\r\nhello", error.clone()),
            ("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", error.clone()),
            ("HTTP/2 200 OK\r\nContent-Length: 5\r\n\r\nhello", invalid.clone()),
            ("HTTP/1.1 200 OK\nContent-Length: 5\n\nhello", invalid.clone()),
            ("", Err(Error::ControlServiceRequestFail)),
            // Content-Length is a number of strtoull(), followed by spaces or tabs only, and the last one counts
            ("HTTP/1.1 200 OK\r\nContent-Length: 005\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 200 OK\r\nContent-Length:5\r\nContent-Length: 5 \t\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 4\r\n\r\nhello", ok("hell")),
            ("HTTP/1.1 200 OK\r\nContent-Length:   \r\n\r\nhello", ok("")),
            ("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhello", ok("hel")),
            ("HTTP/1.1 200 OK\r\nContent-Length: -5\r\n\r\nhello", invalid.clone()),
            ("HTTP/1.1 200 OK\r\nContent-Length: 0x5\r\n\r\nhello", invalid.clone()),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5, 5\r\n\r\nhello", invalid.clone()),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5 5\r\n\r\nhello", invalid.clone()),
            ("HTTP/1.1 200 OK\r\nContent-Length: 99999999999999999999999\r\n\r\nhello", invalid.clone()),
            // Other headers, and lines without a colon, are ignored, so the body ends with the connection
            ("HTTP/1.1 200 OK\r\nContent-Length : 5\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 200 OK\r\nno colon\r\n\r\nhello", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding:\r\n\r\nhello", ok("hello")),
            // Any Transfer-Encoding that contains "chunked" is chunked, which overrides Content-Length
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: notchunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: , Chunked\r\n\r\nA;a=b\r\nhello, you\r\n0\r\n\r\n", ok("hello, you")),
            ("HTTP/1.1 200 OK\r\nTRANSFER-ENCODING: chunked\r\nContent-Length: 1\r\n\r\n5 ;a\r\nhello\r\n00\r\n\r\n", ok("hello")),
            // The size of a chunk is a hexadecimal number of strtoull(), and the rest of its line is ignored
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n0\r\n\r\n", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0x5\r\nhello\r\n0\r\n\r\n", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5x\r\nhello\r\n-0\r\n\r\n", ok("hello")),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\r\nhello\r\n0\r\n\r\n", invalid.clone()),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffff\r\nhello\r\n0\r\n\r\n", invalid.clone()),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n", invalid.clone()),
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloX\r\n0\r\n\r\n", invalid.clone()),
        ];
        for (response, expected) in cases {
            assert_eq!(parse(response), expected, "{response:?}");
        }

        // Before the server closes the connection, a response without its end is incomplete, even if it is not HTTP
        for response in [
            "this is not http",
            "HTTP/1.1 200 OK\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nhello",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
        ] {
            assert_eq!(parse_response(response.as_bytes(), false), Ok(Parsed::Incomplete), "{response:?}");
        }
    }

    #[test]
    fn call_closed_without_answer() {
        assert_call(None, Err(Error::ControlServiceRequestFail));
    }

    // An address of the loopback interface where nothing listens, as the listening socket is closed
    fn closed_address() -> SocketAddr {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.local_addr().unwrap()
    }

    // A host with several addresses, of which the first one does not accept connections
    #[test]
    fn call_second_address() {
        // A mock server that answers one call
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello".to_vec();
        let mock = MockServer::start(vec![MockReply::new(&format!("/api{PROCEDURE}"), Some(response))]);

        // The URL of the mock server has one address, which comes second, after an address where nothing listens
        let mut server = server(&mock.url).unwrap();
        assert_eq!(server.addrs.len(), 1);
        server.addrs.insert(0, Address::Tcp(closed_address()));

        // The call cannot connect to the first address, and gets its response from the second one
        let result = call(&server, PROCEDURE, &[]);
        mock.stop();

        assert_eq!(result.unwrap(), b"hello");
    }

    #[test]
    fn call_not_reachable() {
        let server = server(&format!("http://127.0.0.1:{}", closed_address().port())).unwrap();
        assert_eq!(call(&server, PROCEDURE, &[]).unwrap_err(), Error::ControlServiceConnectFail);
    }
}
