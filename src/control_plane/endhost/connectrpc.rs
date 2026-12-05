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

//! A client of unary [ConnectRPC](https://connectrpc.com/docs/protocol) calls over HTTP/1.1, without TLS, like
//! `connectrpc.c` of csnet.
//!
//! The URLs and the responses are handled as bytes, as csnet handles them as C strings.

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(all(unix, not(target_os = "espidf")))]
use std::os::unix::net::UnixStream;
#[cfg(all(unix, not(target_os = "espidf")))]
use std::path::PathBuf;
use std::time::Duration;

use crate::error::{Error, Result};

const HTTP_PORT: u16 = 80;
const MAX_HOST_LEN: usize = 255;
/// The timeout of the connection, of each send and of each receive.
const TIMEOUT: Duration = Duration::from_secs(10);
const INITIAL_RESPONSE_SIZE: usize = 4096;
const MAX_RESPONSE_SIZE: usize = 16 * 1024 * 1024;

/// The address of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// A TCP address.
    Tcp(SocketAddr),
    /// The path of a Unix socket. lwIP, the TCP/IP stack of ESP-IDF, has no Unix sockets, so a `unix:` URL is not
    /// supported on the ESP32.
    #[cfg(all(unix, not(target_os = "espidf")))]
    Unix(PathBuf),
}

/// A server of unary ConnectRPC calls over HTTP/1.1.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    /// The addresses of the host, which a call tries in order.
    pub addrs: Vec<Address>,
    /// The value of the Host header.
    pub host: Vec<u8>,
    /// The prefix of the path of each procedure, without a trailing slash.
    pub path_prefix: Vec<u8>,
}

/// Whether a byte is a space for `strtoul()` (`isspace()` of the C locale).
fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// Parses an unsigned number like `strtoul()` and `strtoull()` of C: leading spaces, a sign, for base 16 an optional
/// `0x`, and the digits, of which a too large value saturates and a negative one wraps around. Returns the value and
/// the number of bytes parsed, which is 0 if there are no digits.
fn strtoull(s: &[u8], base: u32) -> (u64, usize) {
    let mut i = 0;
    while i < s.len() && is_c_space(s[i]) {
        i += 1;
    }
    let negative = i < s.len() && s[i] == b'-';
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        i += 1;
    }
    if base == 16
        && i + 2 < s.len()
        && s[i] == b'0'
        && (s[i + 1] | 0x20) == b'x'
        && (s[i + 2] as char).is_digit(16)
    {
        i += 2;
    }
    let start = i;
    let mut value: u64 = 0;
    let mut overflow = false;
    while i < s.len() {
        let Some(digit) = (s[i] as char).to_digit(base) else { break };
        match value.checked_mul(u64::from(base)).and_then(|v| v.checked_add(u64::from(digit))) {
            Some(v) => value = v,
            None => overflow = true,
        }
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    if overflow {
        (u64::MAX, i)
    } else if negative {
        (value.wrapping_neg(), i)
    } else {
        (value, i)
    }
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
    /// Sets up a server from a URL of the form `http://<host>[:<port>][/<prefix>]` or `unix:<path>`. The host is an IP
    /// address, an IPv6 address in brackets, or a name, which is looked up, and the URL has no user information, query
    /// or fragment, and no spaces or control characters. Returns [`Error::NotSupported`] for an
    /// https URL, [`Error::AddrInvalid`] for another invalid URL, and [`Error::ControlServiceConnectFail`] if the name
    /// has no address or cannot be looked up.
    pub fn new(url: &[u8]) -> Result<Server> {
        if starts_with(url, "https://") {
            return Err(Error::NotSupported);
        }

        if let Some(path) = url.strip_prefix(b"unix:") {
            #[cfg(all(unix, not(target_os = "espidf")))]
            {
                use std::os::unix::ffi::OsStrExt;
                let path = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
                // The path has to fit the address of a Unix socket
                if path.as_os_str().is_empty() || std::os::unix::net::SocketAddr::from_pathname(path).is_err() {
                    return Err(Error::AddrInvalid);
                }
                return Ok(Server {
                    addrs: vec![Address::Unix(path.to_path_buf())],
                    host: b"localhost".to_vec(),
                    path_prefix: Vec::new(),
                });
            }
            #[cfg(not(all(unix, not(target_os = "espidf"))))]
            {
                let _ = path;
                return Err(Error::NotSupported);
            }
        }

        let Some(rest) = url.strip_prefix(b"http://") else {
            return Err(Error::AddrInvalid);
        };
        let slash = rest.iter().position(|&c| c == b'/').unwrap_or(rest.len());
        let (authority, prefix) = rest.split_at(slash);
        if !is_valid_url_part(authority, true) || !is_valid_url_part(prefix, false) {
            return Err(Error::AddrInvalid);
        }
        // All the addresses of the host
        let addrs = lookup(authority, true, HTTP_PORT)?.into_iter().map(Address::Tcp).collect();

        // The prefix of the paths, without a trailing slash
        let mut prefix_len = prefix.len();
        while prefix_len > 0 && prefix[prefix_len - 1] == b'/' {
            prefix_len -= 1;
        }
        Ok(Server { addrs, host: authority.to_vec(), path_prefix: prefix[..prefix_len].to_vec() })
    }
}

/// A connection to a server.
enum Stream {
    Tcp(TcpStream),
    #[cfg(all(unix, not(target_os = "espidf")))]
    Unix(UnixStream),
}

impl Stream {
    fn connect(addr: &Address) -> std::io::Result<Stream> {
        let stream = match addr {
            Address::Tcp(addr) => Stream::Tcp(TcpStream::connect_timeout(addr, TIMEOUT)?),
            #[cfg(all(unix, not(target_os = "espidf")))]
            Address::Unix(path) => Stream::Unix(UnixStream::connect(path)?),
        };
        match &stream {
            Stream::Tcp(s) => {
                s.set_read_timeout(Some(TIMEOUT))?;
                s.set_write_timeout(Some(TIMEOUT))?;
            }
            #[cfg(all(unix, not(target_os = "espidf")))]
            Stream::Unix(s) => {
                s.set_read_timeout(Some(TIMEOUT))?;
                s.set_write_timeout(Some(TIMEOUT))?;
            }
        }
        Ok(stream)
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.read(buf),
            #[cfg(all(unix, not(target_os = "espidf")))]
            Stream::Unix(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Tcp(s) => s.write(buf),
            #[cfg(all(unix, not(target_os = "espidf")))]
            Stream::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Reads until the server closes the connection.
fn receive_all(stream: &mut Stream) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(INITIAL_RESPONSE_SIZE);
    let mut chunk = [0u8; INITIAL_RESPONSE_SIZE];
    loop {
        // csnet keeps a byte of its buffer of at most 16 MiB for a terminating 0
        if buf.len() == MAX_RESPONSE_SIZE - 1 {
            return Err(Error::ControlServiceResponseInvalid);
        }
        let max = chunk.len().min(MAX_RESPONSE_SIZE - 1 - buf.len());
        match stream.read(&mut chunk[..max]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::ControlServiceRequestFail),
        }
    }
    if buf.is_empty() {
        return Err(Error::ControlServiceRequestFail);
    }
    Ok(buf)
}

/// Finds a byte string in a buffer.
fn find(buf: &[u8], needle: &[u8]) -> Option<usize> {
    buf.windows(needle.len()).position(|w| w == needle)
}

/// Decodes a body with the chunked transfer coding, see RFC 9112, section 7.1.
fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
    let invalid = Error::ControlServiceResponseInvalid;
    let mut decoded = Vec::new();
    let mut read = 0;
    loop {
        let (chunk_size, parsed) = strtoull(&body[read..], 16);
        let size_end = read + parsed;
        let line_end = find(&body[size_end..], b"\r\n").map(|i| size_end + i);
        let (Some(line_end), true) = (line_end, parsed > 0) else { return Err(invalid) };
        read = line_end + 2;
        if chunk_size == 0 {
            return Ok(decoded);
        }
        let remaining = (body.len() - read) as u64;
        if chunk_size > remaining || remaining - chunk_size < 2 {
            return Err(invalid);
        }
        let chunk_size = chunk_size as usize;
        if &body[read + chunk_size..read + chunk_size + 2] != b"\r\n" {
            return Err(invalid);
        }
        decoded.extend_from_slice(&body[read..read + chunk_size]);
        read += chunk_size + 2;
    }
}

/// Whether a header line has a name, compared without case, followed by a colon.
fn header_value<'a>(line: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let name_len = name.len() + 1;
    (line.len() > name_len && line[..name.len()].eq_ignore_ascii_case(name.as_bytes()) && line[name.len()] == b':')
        .then(|| &line[name_len..])
}

/// Finds the body of an HTTP response with the status code 200, see RFC 9112.
fn parse_response(response: &[u8]) -> Result<Vec<u8>> {
    let invalid = Error::ControlServiceResponseInvalid;
    let headers_end = find(response, b"\r\n\r\n");
    let Some(headers_end) = headers_end.filter(|_| response.len() >= "HTTP/1.1 200".len() && starts_with(response, "HTTP/1."))
    else {
        return Err(invalid);
    };

    // ConnectRPC answers a failed call with another status code and a JSON body that describes the error
    if &response["HTTP/1.1 ".len().."HTTP/1.1 200".len()] != b"200" {
        return Err(Error::ControlServiceError);
    }

    let mut chunked = false;
    let mut content_length = None;
    let mut line = find(response, b"\r\n").unwrap_or(0) + 2;
    while line < headers_end {
        let line_end = line + find(&response[line..headers_end + 2], b"\r\n").unwrap_or(0);
        let header = &response[line..line_end];
        if let Some(value) = header_value(header, "content-length") {
            let (length, parsed) = strtoull(value, 10);
            if !value[parsed..].iter().all(|&c| c == b' ' || c == b'\t') {
                return Err(invalid);
            }
            content_length = Some(length);
        } else if let Some(value) = header_value(header, "transfer-encoding") {
            if value.windows("chunked".len()).any(|w| w.eq_ignore_ascii_case(b"chunked")) {
                chunked = true;
            }
        }
        line = line_end + 2;
    }

    let body = &response[headers_end + 4..];
    if chunked {
        return decode_chunked(body);
    }
    match content_length {
        Some(length) if length > body.len() as u64 => Err(invalid),
        Some(length) => Ok(body[..length as usize].to_vec()),
        None => Ok(body.to_vec()),
    }
}

/// Calls a procedure, for example `/scion.endhost.v1.UnderlayService/ListUnderlays`, with a request message, at the
/// first address of the server that accepts the connection. Returns the message of the response, or
/// [`Error::ControlServiceConnectFail`] if no address accepts the connection.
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

    // The first address of the server that accepts the connection
    let mut stream = server
        .addrs
        .iter()
        .find_map(|addr| Stream::connect(addr).ok())
        .ok_or(Error::ControlServiceConnectFail)?;
    stream.write_all(&header).map_err(|_| Error::ControlServiceRequestFail)?;
    stream.write_all(request).map_err(|_| Error::ControlServiceRequestFail)?;

    let response = receive_all(&mut stream)?;
    parse_response(&response)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, TcpListener};

    use super::*;
    use crate::control_plane::endhost::mock_server::{MockReply, MockServer};

    const PROCEDURE: &str = "/scion.endhost.v1.UnderlayService/ListUnderlays";

    fn server(url: &str) -> Result<Server> {
        Server::new(url.as_bytes())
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
    fn server_init_unix_socket() {
        let server = server("unix:/run/scion/endhost.sock").unwrap();
        assert_eq!(server.addrs, [Address::Unix(PathBuf::from("/run/scion/endhost.sock"))]);
    }

    #[test]
    fn server_init_invalid_urls() {
        assert_eq!(server("https://10.0.0.1").unwrap_err(), Error::NotSupported);
        for url in ["ftp://10.0.0.1", "http://10.0.0.1:65536", "http://[::1", "http://", "unix:"] {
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

    // Calls the procedure on a mock server that answers with a response, and checks the result
    fn assert_call(response: Option<&str>, unix_socket: bool, expected: Result<&str>) {
        let path = if unix_socket { PROCEDURE.to_string() } else { format!("/api{PROCEDURE}") };
        let request = [0x08, 0x01];
        let reply = MockReply {
            request: Some(request.to_vec()),
            ..MockReply::new(&path, response.map(|r| r.as_bytes().to_vec()))
        };
        let mock = MockServer::start(vec![reply], unix_socket);

        let server = server(&mock.url).unwrap();
        let result = call(&server, PROCEDURE, &request);
        mock.stop();

        assert_eq!(result, expected.map(|m| m.as_bytes().to_vec()), "{response:?}");
    }

    #[test]
    fn call_content_length() {
        assert_call(Some("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhello"), false, Ok("hello"));
    }

    #[test]
    fn call_chunked() {
        assert_call(
            Some("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;ext=1\r\nlo\r\n0\r\n\r\n"),
            false,
            Ok("hello"),
        );
    }

    #[test]
    fn call_until_closed() {
        assert_call(Some("HTTP/1.1 200 OK\r\nContent-Type: application/proto\r\n\r\nhello"), false, Ok("hello"));
    }

    #[test]
    fn call_unix_socket() {
        assert_call(Some("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"), true, Ok("hello"));
    }

    #[test]
    fn call_error_status() {
        assert_call(
            Some(
                "HTTP/1.1 501 Not Implemented\r\nContent-Type: application/json\r\nContent-Length: 24\r\n\r\n\
                 {\"code\":\"unimplemented\"}",
            ),
            false,
            Err(Error::ControlServiceError),
        );
    }

    #[test]
    fn call_invalid_responses() {
        let invalid = Err(Error::ControlServiceResponseInvalid);
        assert_call(Some("this is not http, it is some plain text of a server"), false, invalid);
        assert_call(Some("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello"), false, invalid);
        assert_call(Some("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n9\r\nhello\r\n0\r\n\r\n"), false, invalid);
    }

    #[test]
    fn call_closed_without_answer() {
        assert_call(None, false, Err(Error::ControlServiceRequestFail));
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
        let mock = MockServer::start(vec![MockReply::new(&format!("/api{PROCEDURE}"), Some(response))], false);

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
