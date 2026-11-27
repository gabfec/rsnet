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

//! DNS based end-host bootstrapping: locates the discovery server of the local network with DNS and downloads the
//! topology from it.
//!
//! See [End Host Bootstrapping - DNS](https://docs.scion.org/en/latest/dev/design/endhost-bootstrap.html#dns).

use std::collections::hash_map::RandomState;
use std::ffi::CString;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use crate::error::{Error, Result};

const DISCOVERY_SERVER_DEFAULT_PORT: u16 = 8041;
const MAX_NAPTR_RECURSION_DEPTH: usize = 5;
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOPOLOGY_SIZE: usize = 16 * 1024 * 1024;

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const TYPE_SRV: u16 = 33;
const TYPE_NAPTR: u16 = 35;

const SERVICE_NAME: &[u8] = b"x-sciondiscovery:tcp";

/// Something that answers DNS queries (class IN). Returns the raw DNS response message.
pub trait Dns {
    fn query(&self, name: &str, rtype: u16) -> Option<Vec<u8>>;
}

/// The resolver of the system.
pub struct SystemDns;

#[link(name = "resolv")]
unsafe extern "C" {
    #[cfg_attr(target_os = "macos", link_name = "res_9_query")]
    fn res_query(
        dname: *const libc::c_char, class: libc::c_int, rtype: libc::c_int, answer: *mut u8, anslen: libc::c_int,
    ) -> libc::c_int;
}

impl Dns for SystemDns {
    fn query(&self, name: &str, rtype: u16) -> Option<Vec<u8>> {
        let name = CString::new(name).ok()?;
        let mut answer = vec![0u8; 4096];
        // SAFETY: the name is a valid C string and the answer buffer is valid for the given length.
        let n = unsafe { res_query(name.as_ptr(), 1, libc::c_int::from(rtype), answer.as_mut_ptr(), answer.len() as _) };
        if n < 0 {
            return None;
        }
        answer.truncate(n as usize);
        Some(answer)
    }
}

// ---- DNS message parsing ----

/// A resource record of the answer section: the offset of the data in the message and its length.
struct Record {
    rdata: usize,
    rdlen: usize,
}

/// Expands a (possibly compressed) domain name that starts at `pos`. Returns the name and the position after the
/// name in the original (uncompressed) position.
fn expand_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        match len & 0xc0 {
            0x00 => {
                let label = msg.get(pos + 1..pos + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label));
                pos += 1 + len;
            }
            0xc0 => {
                let ptr = ((len & 0x3f) << 8) | usize::from(*msg.get(pos + 1)?);
                if end.is_none() {
                    end = Some(pos + 2);
                }
                jumps += 1;
                if jumps > 64 {
                    return None;
                }
                pos = ptr;
            }
            _ => return None,
        }
    }
    Some((name, end.unwrap_or(pos)))
}

/// Parses the answers of the given type of a DNS response.
fn answers(msg: &[u8], rtype: u16) -> Option<Vec<Record>> {
    if msg.len() < 12 {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([msg[4], msg[5]]));
    let ancount = usize::from(u16::from_be_bytes([msg[6], msg[7]]));
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = expand_name(msg, pos)?.1 + 4;
    }
    let mut records = Vec::new();
    for _ in 0..ancount {
        let Some((_, after)) = expand_name(msg, pos) else { break };
        let Some(hdr) = msg.get(after..after + 10) else { break };
        let t = u16::from_be_bytes([hdr[0], hdr[1]]);
        let rdlen = usize::from(u16::from_be_bytes([hdr[8], hdr[9]]));
        let rdata = after + 10;
        if rdata + rdlen > msg.len() {
            break;
        }
        if t == rtype {
            records.push(Record { rdata, rdlen });
        }
        pos = rdata + rdlen;
    }
    Some(records)
}

fn query_a(dns: &dyn Dns, name: &str) -> Option<Vec<Ipv4Addr>> {
    let msg = dns.query(name, TYPE_A)?;
    Some(
        answers(&msg, TYPE_A)?
            .iter()
            .filter(|r| r.rdlen == 4)
            .map(|r| Ipv4Addr::new(msg[r.rdata], msg[r.rdata + 1], msg[r.rdata + 2], msg[r.rdata + 3]))
            .collect(),
    )
}

fn query_aaaa(dns: &dyn Dns, name: &str) -> Option<Vec<Ipv6Addr>> {
    let msg = dns.query(name, TYPE_AAAA)?;
    Some(
        answers(&msg, TYPE_AAAA)?
            .iter()
            .filter(|r| r.rdlen == 16)
            .map(|r| {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&msg[r.rdata..r.rdata + 16]);
                Ipv6Addr::from(ip)
            })
            .collect(),
    )
}

fn query_ptr(dns: &dyn Dns, name: &str) -> Option<Vec<String>> {
    let msg = dns.query(name, TYPE_PTR)?;
    Some(answers(&msg, TYPE_PTR)?.iter().filter_map(|r| expand_name(&msg, r.rdata).map(|n| n.0)).collect())
}

#[derive(Debug, PartialEq, Eq)]
struct Srv {
    priority: u16,
    weight: u16,
    port: u16,
    target: String,
}

fn query_srv(dns: &dyn Dns, name: &str) -> Option<Vec<Srv>> {
    let msg = dns.query(name, TYPE_SRV)?;
    Some(
        answers(&msg, TYPE_SRV)?
            .iter()
            .filter(|r| r.rdlen >= 7)
            .filter_map(|r| {
                let d = &msg[r.rdata..];
                Some(Srv {
                    priority: u16::from_be_bytes([d[0], d[1]]),
                    weight: u16::from_be_bytes([d[2], d[3]]),
                    port: u16::from_be_bytes([d[4], d[5]]),
                    target: expand_name(&msg, r.rdata + 6)?.0,
                })
            })
            .collect(),
    )
}

#[derive(Debug, PartialEq, Eq)]
struct Naptr {
    order: u16,
    preference: u16,
    /// `""`, `"A"` or `"S"`
    flag: &'static str,
    target: String,
}

fn query_naptr(dns: &dyn Dns, name: &str) -> Option<Vec<Naptr>> {
    let msg = dns.query(name, TYPE_NAPTR)?;
    Some(
        answers(&msg, TYPE_NAPTR)?
            .iter()
            .filter(|r| r.rdlen >= 5)
            .filter_map(|r| {
                let d = &msg[r.rdata..r.rdata + r.rdlen];
                let order = u16::from_be_bytes([d[0], d[1]]);
                let preference = u16::from_be_bytes([d[2], d[3]]);
                let char_string = |pos: usize| -> Option<(&[u8], usize)> {
                    let len = usize::from(*d.get(pos)?);
                    Some((d.get(pos + 1..pos + 1 + len)?, pos + 1 + len))
                };
                let (flags, pos) = char_string(4)?;
                // Ignore flags other than 'A', 'S' or empty
                let flag = match flags {
                    b"" => "",
                    b"A" => "A",
                    b"S" => "S",
                    _ => return None,
                };
                let (service, pos) = char_string(pos)?;
                // Ignore services other than scion discovery
                if service != SERVICE_NAME {
                    return None;
                }
                let (regexp, pos) = char_string(pos)?;
                // Regex is not empty
                if !regexp.is_empty() {
                    return None;
                }
                let target = expand_name(&msg, r.rdata + pos)?.0;
                Some(Naptr { order, preference, flag, target })
            })
            .collect(),
    )
}

// ---- fetching the topology from a discovery server ----

fn decode_chunked(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = data.windows(2).position(|w| w == b"\r\n")?;
        let size_str = std::str::from_utf8(&data[..line_end]).ok()?;
        let size = usize::from_str_radix(size_str.split(';').next()?.trim(), 16).ok()?;
        data = &data[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

fn fail<E>(_: E) -> Error {
    Error::BootstrappingFail
}

/// Downloads `http://<addr>/topology` with a plain HTTP/1.1 request. Only a response with the status 200 counts.
fn fetch_topology_from_discovery_server(addr: SocketAddr) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&addr, HTTP_TIMEOUT).map_err(fail)?;
    stream.set_read_timeout(Some(HTTP_TIMEOUT)).map_err(fail)?;
    stream.set_write_timeout(Some(HTTP_TIMEOUT)).map_err(fail)?;
    let host = match addr {
        SocketAddr::V4(a) => format!("{}:{}", a.ip(), a.port()),
        SocketAddr::V6(a) => format!("[{}]:{}", a.ip(), a.port()),
    };
    let request = format!("GET /topology HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).map_err(fail)?;

    let mut response = Vec::new();
    (&mut stream).take(MAX_TOPOLOGY_SIZE as u64).read_to_end(&mut response).map_err(fail)?;

    let header_end = response.windows(4).position(|w| w == b"\r\n\r\n").ok_or(Error::BootstrappingFail)?;
    let head = std::str::from_utf8(&response[..header_end]).map_err(fail)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(Error::BootstrappingFail)?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or(Error::BootstrappingFail)?;
    if status != 200 {
        return Err(Error::BootstrappingFail);
    }
    let mut chunked = false;
    let mut content_length = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked") {
                chunked = true;
            } else if name.eq_ignore_ascii_case("content-length") {
                content_length = value.parse::<usize>().ok();
            }
        }
    }
    let body = &response[header_end + 4..];
    if chunked {
        decode_chunked(body).ok_or(Error::BootstrappingFail)
    } else if let Some(len) = content_length {
        if body.len() < len {
            return Err(Error::BootstrappingFail);
        }
        Ok(body[..len].to_vec())
    } else {
        Ok(body.to_vec())
    }
}

// ---- discovery ----

fn random() -> u64 {
    RandomState::new().build_hasher().finish()
}

struct Discovery<'a> {
    dns: &'a dyn Dns,
    fetch: &'a dyn Fn(SocketAddr) -> Result<Vec<u8>>,
}

impl Discovery<'_> {
    fn resolve_a(&self, name: &str, port: u16) -> Option<Vec<u8>> {
        query_a(self.dns, name)?
            .into_iter()
            .find_map(|ip| (self.fetch)(SocketAddr::new(IpAddr::V4(ip), port)).ok())
    }

    fn resolve_aaaa(&self, name: &str, port: u16) -> Option<Vec<u8>> {
        query_aaaa(self.dns, name)?
            .into_iter()
            .find_map(|ip| (self.fetch)(SocketAddr::new(IpAddr::V6(ip), port)).ok())
    }

    fn resolve_srv(&self, name: &str) -> Option<Vec<u8>> {
        let mut records = query_srv(self.dns, name)?;
        sort_srv(&mut records);
        records
            .iter()
            .find_map(|r| self.resolve_aaaa(&r.target, r.port).or_else(|| self.resolve_a(&r.target, r.port)))
    }

    fn resolve_ptr(&self, name: &str) -> Option<Vec<u8>> {
        query_ptr(self.dns, name)?.iter().find_map(|target| self.resolve_srv(target))
    }

    fn resolve_naptr(&self, name: &str, depth: usize) -> Option<Vec<u8>> {
        if depth > MAX_NAPTR_RECURSION_DEPTH {
            return None;
        }
        let mut records = query_naptr(self.dns, name)?;
        records.sort_by_key(|r| (r.order, r.preference));
        records.iter().find_map(|r| match r.flag {
            "A" => self
                .resolve_aaaa(&r.target, DISCOVERY_SERVER_DEFAULT_PORT)
                .or_else(|| self.resolve_a(&r.target, DISCOVERY_SERVER_DEFAULT_PORT)),
            "S" => self.resolve_srv(&r.target),
            _ => self.resolve_naptr(&r.target, depth + 1),
        })
    }

    fn try_dns_srv(&self, domain: &str) -> Option<Vec<u8>> {
        self.resolve_srv(&format!("_sciondiscovery._tcp.{domain}"))
    }

    fn try_dns_sd(&self, domain: &str) -> Option<Vec<u8>> {
        self.resolve_ptr(&format!("_sciondiscovery._tcp.{domain}"))
    }

    fn try_dns_naptr(&self, domain: &str) -> Option<Vec<u8>> {
        self.resolve_naptr(domain, 0)
    }

    fn discover(&self, domain: &str) -> Option<Vec<u8>> {
        self.try_dns_srv(domain).or_else(|| self.try_dns_sd(domain)).or_else(|| self.try_dns_naptr(domain))
    }
}

/// Sorts SRV records by priority; records of the same priority are ordered by weighted random selection (RFC 2782).
fn sort_srv(records: &mut Vec<Srv>) {
    records.sort_by_key(|r| r.priority);
    let mut result = Vec::with_capacity(records.len());
    let mut rest = std::mem::take(records);
    while !rest.is_empty() {
        let priority = rest[0].priority;
        let n = rest.iter().take_while(|r| r.priority == priority).count();
        let mut group: Vec<Srv> = rest.drain(..n).collect();
        while !group.is_empty() {
            let total: u64 = group.iter().map(|r| u64::from(r.weight)).sum();
            let index = if total == 0 {
                (random() % group.len() as u64) as usize
            } else {
                let mut pick = random() % total;
                group
                    .iter()
                    .position(|r| {
                        if pick < u64::from(r.weight) {
                            true
                        } else {
                            pick -= u64::from(r.weight);
                            false
                        }
                    })
                    .unwrap_or(0)
            };
            result.push(group.remove(index));
        }
    }
    *records = result;
}

/// Extracts the domain to search for the discovery server from the content of `resolv.conf`: the first entry of the
/// search list that is not `localdomain`. Without a `search` or `domain` entry, the domain of the host name is used.
fn search_domain(resolv_conf: &str, hostname: &str) -> Option<String> {
    let mut search: Option<Vec<String>> = None;
    for line in resolv_conf.lines() {
        let mut words = line.split_whitespace();
        match words.next() {
            // The last one of `search` and `domain` wins.
            Some("search") => search = Some(words.map(str::to_owned).collect()),
            Some("domain") => search = words.next().map(|d| vec![d.to_owned()]),
            _ => {}
        }
    }
    let list = search.unwrap_or_else(|| match hostname.split_once('.') {
        Some((_, domain)) if !domain.is_empty() => vec![domain.to_owned()],
        _ => Vec::new(),
    });
    list.into_iter().find(|d| d != "localdomain")
}

fn system_search_domain() -> Option<String> {
    let resolv_conf = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for the given length.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr() as *mut libc::c_char, buf.len() - 1) };
    let hostname = if rc == 0 {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    } else {
        String::new()
    };
    search_domain(&resolv_conf, &hostname)
}

/// Locates the discovery server of the domain with DNS and downloads the topology from it.
pub fn discover_topology(dns: &dyn Dns, fetch: &dyn Fn(SocketAddr) -> Result<Vec<u8>>, domain: &str) -> Result<Vec<u8>> {
    Discovery { dns, fetch }.discover(domain).ok_or(Error::BootstrappingFail)
}

/// Tries to automatically bootstrap the topology and store it in the file `topology_path`.
///
/// Currently, only the DNS bootstrapping method is supported.
pub fn bootstrap(topology_path: impl AsRef<Path>) -> Result<()> {
    // Search domain unknown, cannot use DNS to search discovery server
    let domain = system_search_domain().ok_or(Error::BootstrappingFail)?;
    let topology = discover_topology(&SystemDns, &fetch_topology_from_discovery_server, &domain)?;
    std::fs::write(topology_path, topology).map_err(|_| Error::FileNotFound)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    // ---- a DNS message builder ----

    fn name_bytes(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name.split('.').filter(|l| !l.is_empty()) {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// A response with the question `qname` and the given answers (type, rdata). The names in the answers use a
    /// compression pointer to the question name.
    fn response(qname: &str, qtype: u16, answers: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut msg = vec![0x12, 0x34, 0x81, 0x80, 0, 1];
        msg.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        msg.extend_from_slice(&[0, 0, 0, 0]);
        msg.extend_from_slice(&name_bytes(qname));
        msg.extend_from_slice(&qtype.to_be_bytes());
        msg.extend_from_slice(&1u16.to_be_bytes());
        for (t, rdata) in answers {
            msg.extend_from_slice(&[0xc0, 12]);
            msg.extend_from_slice(&t.to_be_bytes());
            msg.extend_from_slice(&1u16.to_be_bytes());
            msg.extend_from_slice(&60u32.to_be_bytes());
            msg.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            msg.extend_from_slice(rdata);
        }
        msg
    }

    fn srv_rdata(priority: u16, weight: u16, port: u16, target: &str) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&priority.to_be_bytes());
        r.extend_from_slice(&weight.to_be_bytes());
        r.extend_from_slice(&port.to_be_bytes());
        r.extend_from_slice(&name_bytes(target));
        r
    }

    fn naptr_rdata(order: u16, pref: u16, flags: &str, service: &str, regexp: &str, target: &str) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&order.to_be_bytes());
        r.extend_from_slice(&pref.to_be_bytes());
        for s in [flags, service, regexp] {
            r.push(s.len() as u8);
            r.extend_from_slice(s.as_bytes());
        }
        r.extend_from_slice(&name_bytes(target));
        r
    }

    #[derive(Default)]
    struct FakeDns {
        answers: HashMap<(String, u16), Vec<(u16, Vec<u8>)>>,
    }

    impl FakeDns {
        fn add(&mut self, name: &str, rtype: u16, rdata: Vec<u8>) {
            self.answers.entry((name.to_owned(), rtype)).or_default().push((rtype, rdata));
        }
    }

    impl Dns for FakeDns {
        fn query(&self, name: &str, rtype: u16) -> Option<Vec<u8>> {
            let answers = self.answers.get(&(name.to_owned(), rtype))?;
            Some(response(name, rtype, answers))
        }
    }

    /// A discovery server that answers requests with the given raw response.
    fn http_server(response: Vec<u8>) -> (SocketAddr, thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 256];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            stream.write_all(&response).unwrap();
            String::from_utf8(request).unwrap()
        });
        (addr, handle)
    }

    const TOPOLOGY: &str = "{\"isd_as\": \"1-ff00:0:111\"}";

    fn ok_response(body: &str) -> Vec<u8> {
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).into_bytes()
    }

    #[test]
    fn fetch_topology() {
        let (addr, handle) = http_server(ok_response(TOPOLOGY));
        assert_eq!(fetch_topology_from_discovery_server(addr).unwrap(), TOPOLOGY.as_bytes());
        let request = handle.join().unwrap();
        assert!(request.starts_with("GET /topology HTTP/1.1\r\n"));
        assert!(request.contains(&format!("Host: {}\r\n", addr)));
    }

    #[test]
    fn fetch_topology_chunked() {
        let body = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n", &TOPOLOGY[..5], TOPOLOGY.len() - 5, &TOPOLOGY[5..]);
        let (addr, handle) = http_server(body.into_bytes());
        assert_eq!(fetch_topology_from_discovery_server(addr).unwrap(), TOPOLOGY.as_bytes());
        handle.join().unwrap();
    }

    #[test]
    fn fetch_topology_not_found() {
        let (addr, handle) = http_server(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec());
        assert_eq!(fetch_topology_from_discovery_server(addr).unwrap_err(), Error::BootstrappingFail);
        handle.join().unwrap();
    }

    #[test]
    fn fetch_topology_nothing_listens() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        assert_eq!(fetch_topology_from_discovery_server(addr).unwrap_err(), Error::BootstrappingFail);
    }

    fn fetch_from(addr: SocketAddr) -> impl Fn(SocketAddr) -> Result<Vec<u8>> {
        // The records point to unreachable addresses, the discovery server is at `addr`.
        move |requested| {
            if requested.port() == addr.port() {
                fetch_topology_from_discovery_server(addr)
            } else {
                Err(Error::BootstrappingFail)
            }
        }
    }

    #[test]
    fn discovery_with_srv_record() {
        let (addr, handle) = http_server(ok_response(TOPOLOGY));
        let mut dns = FakeDns::default();
        dns.add("_sciondiscovery._tcp.example.com", TYPE_SRV, srv_rdata(10, 1, 9, "dead.example.com"));
        dns.add("_sciondiscovery._tcp.example.com", TYPE_SRV, srv_rdata(5, 1, addr.port(), "ds.example.com"));
        dns.add("ds.example.com", TYPE_A, vec![127, 0, 0, 1]);
        let topology = discover_topology(&dns, &fetch_from(addr), "example.com").unwrap();
        handle.join().unwrap();
        assert_eq!(topology, TOPOLOGY.as_bytes());
    }

    #[test]
    fn discovery_with_aaaa_record() {
        let (addr, handle) = http_server(ok_response(TOPOLOGY));
        let mut dns = FakeDns::default();
        dns.add("_sciondiscovery._tcp.example.com", TYPE_SRV, srv_rdata(0, 0, addr.port(), "ds.example.com"));
        let mut ip = [0u8; 16];
        ip[15] = 1;
        dns.add("ds.example.com", TYPE_AAAA, ip.to_vec());
        let topology = discover_topology(&dns, &fetch_from(addr), "example.com").unwrap();
        handle.join().unwrap();
        assert_eq!(topology, TOPOLOGY.as_bytes());
    }

    #[test]
    fn discovery_with_dns_sd() {
        let (addr, handle) = http_server(ok_response(TOPOLOGY));
        let mut dns = FakeDns::default();
        dns.add("_sciondiscovery._tcp.example.com", TYPE_PTR, name_bytes("instance._sciondiscovery._tcp.example.com"));
        dns.add("instance._sciondiscovery._tcp.example.com", TYPE_SRV, srv_rdata(0, 0, addr.port(), "ds.example.com"));
        dns.add("ds.example.com", TYPE_A, vec![127, 0, 0, 1]);
        let topology = discover_topology(&dns, &fetch_from(addr), "example.com").unwrap();
        handle.join().unwrap();
        assert_eq!(topology, TOPOLOGY.as_bytes());
    }

    #[test]
    fn discovery_with_naptr_record() {
        let (addr, handle) = http_server(ok_response(TOPOLOGY));
        let mut dns = FakeDns::default();
        // Ignored: wrong service, non-empty regex and an unsupported flag.
        dns.add("example.com", TYPE_NAPTR, naptr_rdata(1, 1, "A", "other:tcp", "", "wrong.example.com"));
        dns.add("example.com", TYPE_NAPTR, naptr_rdata(1, 2, "A", "x-sciondiscovery:tcp", "!a!b!", "wrong.example.com"));
        dns.add("example.com", TYPE_NAPTR, naptr_rdata(1, 3, "U", "x-sciondiscovery:tcp", "", "wrong.example.com"));
        // An empty flag refers to another NAPTR record, which refers to a SRV record.
        dns.add("example.com", TYPE_NAPTR, naptr_rdata(2, 1, "", "x-sciondiscovery:tcp", "", "next.example.com"));
        dns.add("next.example.com", TYPE_NAPTR, naptr_rdata(1, 1, "S", "x-sciondiscovery:tcp", "", "srv.example.com"));
        dns.add("srv.example.com", TYPE_SRV, srv_rdata(0, 0, addr.port(), "ds.example.com"));
        dns.add("ds.example.com", TYPE_A, vec![127, 0, 0, 1]);
        let topology = discover_topology(&dns, &fetch_from(addr), "example.com").unwrap();
        handle.join().unwrap();
        assert_eq!(topology, TOPOLOGY.as_bytes());
    }

    #[test]
    fn naptr_records_are_parsed_and_filtered() {
        let mut dns = FakeDns::default();
        dns.add("d", TYPE_NAPTR, naptr_rdata(5, 7, "A", "x-sciondiscovery:tcp", "", "a.example.com"));
        dns.add("d", TYPE_NAPTR, naptr_rdata(1, 1, "A", "x-other:tcp", "", "b.example.com"));
        let records = query_naptr(&dns, "d").unwrap();
        assert_eq!(
            records,
            vec![Naptr { order: 5, preference: 7, flag: "A", target: "a.example.com".to_owned() }]
        );
    }

    #[test]
    fn naptr_recursion_is_limited() {
        let mut dns = FakeDns::default();
        dns.add("example.com", TYPE_NAPTR, naptr_rdata(1, 1, "", "x-sciondiscovery:tcp", "", "example.com"));
        let fetch = |_: SocketAddr| -> Result<Vec<u8>> { Err(Error::BootstrappingFail) };
        assert_eq!(discover_topology(&dns, &fetch, "example.com").unwrap_err(), Error::BootstrappingFail);
    }

    #[test]
    fn discovery_without_records_fails() {
        let dns = FakeDns::default();
        let fetch = |_: SocketAddr| -> Result<Vec<u8>> { Ok(Vec::new()) };
        assert_eq!(discover_topology(&dns, &fetch, "example.com").unwrap_err(), Error::BootstrappingFail);
    }

    #[test]
    fn srv_records_are_sorted_by_priority() {
        for _ in 0..20 {
            let mut records = vec![
                Srv { priority: 2, weight: 0, port: 1, target: "c".into() },
                Srv { priority: 1, weight: 5, port: 2, target: "a".into() },
                Srv { priority: 1, weight: 0, port: 3, target: "b".into() },
                Srv { priority: 0, weight: 0, port: 4, target: "z".into() },
            ];
            sort_srv(&mut records);
            assert_eq!(records[0].target, "z");
            assert_eq!(records[3].target, "c");
            let mut middle = [records[1].target.clone(), records[2].target.clone()];
            middle.sort();
            assert_eq!(middle, ["a", "b"]);
        }
    }

    #[test]
    fn expand_name_follows_compression() {
        let mut msg = vec![0u8; 12];
        msg.extend_from_slice(&name_bytes("example.com"));
        let ptr_pos = msg.len();
        msg.extend_from_slice(&[3, b'w', b'w', b'w', 0xc0, 12]);
        assert_eq!(expand_name(&msg, 12).unwrap(), ("example.com".to_owned(), ptr_pos));
        assert_eq!(expand_name(&msg, ptr_pos).unwrap(), ("www.example.com".to_owned(), msg.len()));
        // A pointer loop is rejected.
        let looping = [0xc0u8, 0];
        assert!(expand_name(&looping, 0).is_none());
    }

    #[test]
    fn search_domain_from_resolv_conf() {
        assert_eq!(search_domain("nameserver 1.1.1.1\nsearch example.com ethz.ch\n", "h"), Some("example.com".into()));
        assert_eq!(search_domain("search localdomain example.org\n", "h"), Some("example.org".into()));
        assert_eq!(search_domain("search a.com\ndomain b.com\n", "h"), Some("b.com".into()));
        assert_eq!(search_domain("search localdomain\n", "h"), None);
        assert_eq!(search_domain("nameserver 1.1.1.1\n", "host.lan.example"), Some("lan.example".into()));
        assert_eq!(search_domain("", "host"), None);
    }
}
