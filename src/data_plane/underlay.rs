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

//! The underlay: the IP network the SCION packets are sent over.

use std::net::{SocketAddr, UdpSocket};

use crate::addr::AddrFamily;
use crate::error::{Error, Result};

/// Determines which source address can be used to communicate with the underlay address by connecting a UDP socket
/// to it (which sends nothing).
pub fn probe(underlay: &SocketAddr) -> Result<SocketAddr> {
    let local = SocketAddr::new(AddrFamily::of(&underlay.ip()).unspecified(), 0);
    let socket = UdpSocket::bind(local).map_err(|_| Error::Generic)?;
    socket.connect(underlay).map_err(|_| Error::Generic)?;
    socket.local_addr().map_err(|_| Error::Generic)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_underlay_probe_ipv4_loopback() {
        let remote: SocketAddr = "127.0.0.1:30042".parse().unwrap();
        let local = probe(&remote).unwrap();
        // Connecting to a loopback address selects a loopback source address.
        assert_eq!(local.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    // test_underlay_probe_unknown_address_family is not ported: a SocketAddr cannot have an unknown address family.
}
