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

//! The local topology: how to reach the SCION infrastructure of the local AS.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde_json::Value;

use crate::addr::AddrFamily;
use crate::control_plane::path_metadata::IfId;
use crate::error::{Error, Result};
use crate::ia::Ia;

/// Matches any interface when determining the next underlay hop.
pub const INTERFACE_ANY: IfId = 0;

/// A border router of the local AS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BorderRouter {
    /// The ids of the interfaces of the border router.
    pub ifids: Vec<IfId>,
    /// The underlay address of the border router.
    pub addr: SocketAddr,
}

/// A topology context in SCION. Contains information about how to reach the SCION infrastructure.
#[derive(Clone, Debug)]
pub struct Topology {
    pub ia: Ia,
    pub local_core: bool,
    /// The address of the control service.
    pub cs_addr: SocketAddr,
    pub local_addr_family: AddrFamily,
    pub border_routers: Vec<BorderRouter>,
}

/// Parses an address of the form `1.2.3.4:80` or `[::1]:80`.
fn parse_address(s: &str) -> Result<SocketAddr> {
    let invalid = Error::TopologyInvalid;
    let colon = s.rfind(':').ok_or(invalid)?;
    let (ip_str, port_str) = (&s[..colon], &s[colon + 1..]);
    let ip: IpAddr = if ip_str.contains('[') && ip_str.contains(']') {
        // IPv6, which was "[IP]:Port"
        let inner = ip_str.strip_prefix('[').and_then(|r| r.strip_suffix(']')).ok_or(invalid)?;
        IpAddr::V6(inner.parse().map_err(|_| invalid)?)
    } else {
        IpAddr::V4(ip_str.parse().map_err(|_| invalid)?)
    };
    let port: u16 = port_str.parse().map_err(|_| invalid)?;
    Ok(SocketAddr::new(ip, port))
}

fn parse_control_service(value: Option<&Value>) -> Result<SocketAddr> {
    let services = value.and_then(Value::as_object).ok_or(Error::TopologyInvalid)?;
    // The JSON structure would allow multiple control services, but currently only 1 is supported.
    let (_, service) = services.iter().next().ok_or(Error::TopologyInvalid)?;
    let addr = service.get("addr").and_then(Value::as_str).ok_or(Error::TopologyInvalid)?;
    parse_address(addr)
}

fn parse_border_routers(value: Option<&Value>) -> Result<Vec<BorderRouter>> {
    let routers = value.and_then(Value::as_object).ok_or(Error::TopologyInvalid)?;
    let mut result = Vec::with_capacity(routers.len());
    for (_, router) in routers {
        let internal = router.get("internal_addr").and_then(Value::as_str).ok_or(Error::TopologyInvalid)?;
        let addr = parse_address(internal)?;
        let interfaces = router.get("interfaces").and_then(Value::as_object).ok_or(Error::TopologyInvalid)?;
        // The interface ids are the keys of the interfaces object.
        let ifids = interfaces.keys().map(|k| k.parse::<IfId>().map_err(|_| Error::TopologyInvalid)).collect::<Result<_>>()?;
        result.push(BorderRouter { ifids, addr });
    }
    Ok(result)
}

impl Topology {
    /// Loads a topology from a topology file (`topology.json`).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Topology> {
        let contents = std::fs::read(path.as_ref()).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => Error::FileNotFound,
            _ => Error::TopologyInvalid,
        })?;
        Topology::from_json(&contents)
    }

    /// Parses a topology from the JSON of a topology file.
    pub fn from_json(json: &[u8]) -> Result<Topology> {
        let root: Value = serde_json::from_slice(json).map_err(|_| Error::TopologyInvalid)?;
        if !root.is_object() {
            return Err(Error::TopologyInvalid);
        }

        let local_core = root
            .get("attributes")
            .and_then(Value::as_array)
            .is_some_and(|attrs| attrs.iter().any(|a| a.as_str() == Some("core")));
        let ia = root
            .get("isd_as")
            .and_then(Value::as_str)
            .ok_or(Error::TopologyInvalid)
            .and_then(|s| Ia::parse(s).map_err(|_| Error::TopologyInvalid))?;
        let cs_addr = parse_control_service(root.get("control_service"))?;
        // The address family of the control service is the address family of the topology.
        let local_addr_family = AddrFamily::of(&cs_addr.ip());
        let border_routers = parse_border_routers(root.get("border_routers"))?;

        Ok(Topology { ia, local_core, cs_addr, local_addr_family, border_routers })
    }

    /// The IA of the local AS.
    pub fn local_ia(&self) -> Ia {
        self.ia
    }

    /// Whether the local AS is a core AS.
    pub fn is_local_as_core(&self) -> bool {
        self.local_core
    }

    /// The underlay address of the next hop for the given interface. For `INTERFACE_ANY` an arbitrary border router is
    /// used.
    pub fn next_underlay_hop(&self, ifid: IfId) -> Result<SocketAddr> {
        for br in &self.border_routers {
            if ifid == INTERFACE_ANY {
                return Ok(br.addr);
            }
            if br.ifids.contains(&ifid) {
                return Ok(br.addr);
            }
        }
        Err(Error::TopologyInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn testdata(filename: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/testdata").join(filename)
    }

    fn load_topology(filename: &str) -> Topology {
        Topology::from_file(testdata(filename)).unwrap()
    }

    fn assert_load_rejected(filename: &str) {
        assert_eq!(Topology::from_file(testdata(filename)).unwrap_err(), Error::TopologyInvalid);
    }

    #[test]
    fn topology_minimal() {
        let topo = load_topology("minimal.json");
        assert_eq!(topo.local_ia(), Ia::parse("1-ff00:0:111").unwrap());
        assert!(!topo.is_local_as_core());
        assert_eq!(topo.border_routers.len(), 1);
        assert_eq!(topo.cs_addr, "127.0.0.1:31000".parse().unwrap());

        assert_eq!(topo.next_underlay_hop(1).unwrap(), "127.0.0.2:31002".parse().unwrap());
        assert!(topo.next_underlay_hop(INTERFACE_ANY).is_ok());
        assert_eq!(topo.next_underlay_hop(99).unwrap_err(), Error::TopologyInvalid);
    }

    #[test]
    fn topology_core_as() {
        assert!(load_topology("core_as.json").is_local_as_core());
    }

    #[test]
    fn topology_ipv6_addresses() {
        let topo = load_topology("ipv6.json");
        let underlay = topo.next_underlay_hop(7).unwrap();
        assert_eq!(AddrFamily::of(&underlay.ip()), AddrFamily::Inet6);
        assert_eq!(underlay, "[fd00:f00d:cafe::2]:31002".parse().unwrap());
        assert_eq!(topo.local_addr_family, AddrFamily::Inet6);
    }

    // local_addr_family is derived from the control service address, not from any border router - this holds even
    // when a border router has a different address family than the control service.
    #[test]
    fn topology_address_family_comes_from_control_service() {
        let topo = load_topology("mixed_address_family.json");
        assert_eq!(topo.local_addr_family, AddrFamily::Inet);
    }

    #[test]
    fn topology_missing_isd_as_is_rejected() {
        assert_load_rejected("missing_isd_as.json");
    }

    #[test]
    fn topology_missing_control_service_is_rejected() {
        assert_load_rejected("missing_control_service.json");
    }

    #[test]
    fn topology_missing_border_routers_is_rejected() {
        assert_load_rejected("missing_border_routers.json");
    }

    #[test]
    fn topology_malformed_isd_as_is_rejected() {
        assert_load_rejected("malformed_isd_as.json");
    }

    #[test]
    fn topology_malformed_control_service_address_is_rejected() {
        assert_load_rejected("malformed_control_service_address.json");
    }

    #[test]
    fn topology_malformed_border_router_address_is_rejected() {
        assert_load_rejected("malformed_border_router_address.json");
    }

    #[test]
    fn topology_top_level_non_object_is_rejected() {
        assert_load_rejected("not_a_json_object.json");
    }

    #[test]
    fn topology_invalid_json_is_rejected() {
        assert_load_rejected("invalid_json.json");
    }

    #[test]
    fn topology_empty_file_is_rejected() {
        assert_load_rejected("empty.json");
    }

    #[test]
    fn topology_nonexistent_file_is_rejected() {
        assert_eq!(Topology::from_file("/nonexistent/path/topology.json").unwrap_err(), Error::FileNotFound);
    }

    // Regression test for a bug where only the first interface of each border router was kept.
    // multiple_interfaces_per_border_router.json has two interfaces per border router (104+101, 105+103, 100+102);
    // all six must be reachable via next_underlay_hop.
    #[test]
    fn topology_multiple_interfaces_per_border_router() {
        let topo = load_topology("multiple_interfaces_per_border_router.json");
        for ifid in [104, 101, 105, 103, 100, 102] {
            assert!(topo.next_underlay_hop(ifid).is_ok(), "interface {ifid}");
        }
    }

    #[test]
    fn topology_missing_interfaces_is_rejected() {
        assert_load_rejected("missing_interfaces.json");
    }

    #[test]
    fn parse_address_variants() {
        assert_eq!(parse_address("10.0.0.1:80").unwrap(), "10.0.0.1:80".parse().unwrap());
        assert_eq!(parse_address("[::1]:80").unwrap(), "[::1]:80".parse().unwrap());
        for invalid in ["", "10.0.0.1", "10.0.0.1:", "10.0.0.1:99999", "[::1:80", "::1:80", "a.b.c.d:80"] {
            assert_eq!(parse_address(invalid).unwrap_err(), Error::TopologyInvalid, "{invalid}");
        }
    }
}
