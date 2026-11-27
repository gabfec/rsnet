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

//! Helpers for SCION addresses (an IA together with an IP address and a port).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::error::{Error, Result};
use crate::ia::Ia;

/// The address families that SCION supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddrFamily {
    Inet,
    Inet6,
}

impl AddrFamily {
    /// The OS constant (`AF_INET` or `AF_INET6`).
    pub fn to_raw(self) -> i32 {
        match self {
            AddrFamily::Inet => libc::AF_INET,
            AddrFamily::Inet6 => libc::AF_INET6,
        }
    }

    /// Converts an OS address family constant.
    pub fn from_raw(raw: i32) -> Result<AddrFamily> {
        match raw {
            libc::AF_INET => Ok(AddrFamily::Inet),
            libc::AF_INET6 => Ok(AddrFamily::Inet6),
            _ => Err(Error::AddrFamilyUnknown),
        }
    }

    /// The address family of an IP address.
    pub fn of(ip: &IpAddr) -> AddrFamily {
        match ip {
            IpAddr::V4(_) => AddrFamily::Inet,
            IpAddr::V6(_) => AddrFamily::Inet6,
        }
    }

    /// The wildcard address of the family.
    pub fn unspecified(self) -> IpAddr {
        match self {
            AddrFamily::Inet => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            AddrFamily::Inet6 => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        }
    }
}

/// Parses a SCION address of the form `<IA>,<IP>` (for example `1-ff00:0:110,10.0.0.1`) and combines the IP with
/// the given port.
pub fn parse(s: &str, port: u16) -> Result<(Ia, SocketAddr)> {
    let (ia_str, ip_str) = s.split_once(',').ok_or(Error::AddrInvalid)?;
    let ia = Ia::parse(ia_str).map_err(|_| Error::AddrInvalid)?;
    if ip_str.is_empty() {
        return Err(Error::AddrInvalid);
    }
    let ip: IpAddr = ip_str.parse().map_err(|_| Error::AddrInvalid)?;
    Ok((ia, SocketAddr::new(ip, port)))
}

/// Builds a socket address for an address family from an optional IP string (the wildcard address if `None`).
pub fn from_ip(family: AddrFamily, ip: Option<&str>, port: u16) -> Result<SocketAddr> {
    let ip = match ip {
        None => family.unspecified(),
        Some(s) => match family {
            AddrFamily::Inet => IpAddr::V4(s.parse().map_err(|_| Error::AddrInvalid)?),
            AddrFamily::Inet6 => IpAddr::V6(s.parse().map_err(|_| Error::AddrInvalid)?),
        },
    };
    Ok(SocketAddr::new(ip, port))
}

/// Formats a SCION address like `1-ff00:0:110,10.0.0.1:8080` (IPv6: `...,fd00::1:8080` without brackets, like csnet).
pub fn format(addr: &SocketAddr, ia: Ia) -> String {
    format!("{},{}:{}", ia, addr.ip(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn parse_ipv4() {
        let (ia, addr) = parse("1-ff00:0:133,127.0.0.100", 30041).unwrap();
        assert_eq!(ia, Ia::parse("1-ff00:0:133").unwrap());
        assert_eq!(addr.port(), 30041);
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 100)));
        let (raw, len) = crate::util::sockaddr::to_raw(&addr);
        assert_eq!(raw.ss_family as i32, libc::AF_INET);
        assert_eq!(len as usize, std::mem::size_of::<libc::sockaddr_in>());
    }

    #[test]
    fn parse_ipv6() {
        let (_, addr) = parse("2-ff00:0:222,fd00:f00d:cafe::7f00:55", 1234).unwrap();
        assert_eq!(addr.port(), 1234);
        assert_eq!(addr.ip(), IpAddr::V6("fd00:f00d:cafe::7f00:55".parse::<Ipv6Addr>().unwrap()));
        let (raw, len) = crate::util::sockaddr::to_raw(&addr);
        assert_eq!(raw.ss_family as i32, libc::AF_INET6);
        assert_eq!(len as usize, std::mem::size_of::<libc::sockaddr_in6>());
    }

    #[test]
    fn parse_invalid() {
        for s in [
            "",
            "1-ff00:0:133",
            "1-ff00:0:133,",
            ",127.0.0.1",
            "1-ff00:0:133,not-an-ip",
            "not-an-ia,127.0.0.1",
            "1-ff00:0:133,127.0.0.256",
        ] {
            assert_eq!(parse(s, 1).unwrap_err(), Error::AddrInvalid, "{s:?}");
        }
    }

    #[test]
    fn from_ip_ok() {
        let a = from_ip(AddrFamily::Inet, Some("10.1.2.3"), 80).unwrap();
        assert_eq!(a, "10.1.2.3:80".parse().unwrap());
        let a = from_ip(AddrFamily::Inet6, Some("fd00::2"), 81).unwrap();
        assert_eq!(a, "[fd00::2]:81".parse().unwrap());
    }

    #[test]
    fn from_ip_wildcard() {
        let a = from_ip(AddrFamily::Inet, None, 0).unwrap();
        assert_eq!(a.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(a.port(), 0);
        let a = from_ip(AddrFamily::Inet6, None, 30041).unwrap();
        assert!(a.ip().is_unspecified() && a.is_ipv6());
        assert_eq!(a.port(), 30041);
    }

    #[test]
    fn from_ip_invalid() {
        assert_eq!(from_ip(AddrFamily::Inet, Some("fd00::2"), 1).unwrap_err(), Error::AddrInvalid);
        assert_eq!(from_ip(AddrFamily::Inet6, Some("10.1.2.3"), 1).unwrap_err(), Error::AddrInvalid);
        assert_eq!(from_ip(AddrFamily::Inet, Some("garbage"), 1).unwrap_err(), Error::AddrInvalid);
        assert_eq!(AddrFamily::from_raw(12345).unwrap_err(), Error::AddrFamilyUnknown);
    }

    #[test]
    fn format_addr() {
        let addr: SocketAddr = "10.0.0.1:8080".parse().unwrap();
        assert_eq!(format(&addr, Ia::parse("1-ff00:0:110").unwrap()), "1-ff00:0:110,10.0.0.1:8080");
    }
}
