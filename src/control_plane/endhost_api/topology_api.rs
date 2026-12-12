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

//! The topology of the endhost API: the routers of the local AS, which the endhost API lists as its underlays.

use std::path::Path;
use std::sync::Arc;

use prost::Message;

use super::EndhostApi;
use super::connectrpc::{self, Address, Server};
use crate::addr::AddrFamily;
use crate::control_plane::proto;
use crate::control_plane::topology::{BorderRouter, Topology};
use crate::error::{Error, Result};
use crate::ia::Ia;

const LIST_UNDERLAYS_PROCEDURE: &str = "/scion.endhost.v1.UnderlayService/ListUnderlays";

fn border_router_from_proto(router: &proto::Router) -> Result<BorderRouter> {
    let addr = connectrpc::parse_address(&router.address, false, 0).map_err(|_| Error::TopologyInvalid)?;
    Ok(BorderRouter { ifids: router.interfaces.iter().map(|&i| u64::from(i)).collect(), addr })
}

/// Finds the local AS from the routers: the AS if it is not 0, or else the only AS of the routers. Older endhost API
/// servers send no local ASes.
fn find_ia_of_routers(udp: &proto::UdpUnderlay, ia: Ia) -> Option<Ia> {
    let mut found = 0;
    for router in &udp.routers {
        if if ia.0 != 0 { router.isd_as == ia.0 } else { found == 0 || router.isd_as == found } {
            found = router.isd_as;
        } else if ia.0 == 0 {
            return None;
        }
    }
    (found != 0).then_some(Ia(found))
}

/// The topology of a local AS, or of the only local AS if `ia` is 0, from the underlays of the endhost API.
fn topology_from_underlays(
    response: &proto::ListUnderlaysResponse, ia: Ia, server_family: AddrFamily, server: Server,
) -> Result<Topology> {
    let udp = response.udp.as_ref().ok_or(Error::TopologyInvalid)?;

    let mut local_ia = None;
    for local_as in &udp.local_ases {
        if if ia.0 == 0 { udp.local_ases.len() == 1 } else { local_as.isd_as == ia.0 } {
            local_ia = Some(Ia(local_as.isd_as));
        }
    }
    if udp.local_ases.is_empty() {
        local_ia = find_ia_of_routers(udp, ia);
    }
    let ia = local_ia.ok_or(Error::TopologyInvalid)?;

    let border_routers = udp
        .routers
        .iter()
        .filter(|router| router.isd_as == ia.0)
        .map(border_router_from_proto)
        .collect::<Result<Vec<_>>>()?;

    // The family of the routers, or else of the endhost API
    let local_addr_family = border_routers.first().map(|br| AddrFamily::of(&br.addr.ip())).unwrap_or(server_family);

    Ok(Topology {
        ia,
        local_core: false,
        local_addr_family,
        border_routers,
        control_plane: Arc::new(EndhostApi { server }),
    })
}

/// Creates the topology of a local AS (0 for the only one) with the endhost API at a URL, whose https server is
/// verified with the CA certificates of a file, or else of the system.
pub(crate) fn from_endhost_api(url: &[u8], ia: Ia, ca_file: Option<&Path>) -> Result<Topology> {
    let server = Server::new(url, ca_file)?;

    // 0 asks for all the local ASes
    let request = proto::ListUnderlaysRequest { isd_as: ia.0 };
    let response = connectrpc::call(&server, LIST_UNDERLAYS_PROCEDURE, &request.encode_to_vec())?;
    let response = proto::ListUnderlaysResponse::decode(response.as_slice())
        .map_err(|_| Error::ControlServiceResponseInvalid)?;

    let Address::Tcp(addr) = &server.addrs[0];
    let server_family = AddrFamily::of(&addr.ip());
    topology_from_underlays(&response, ia, server_family, server)
}

impl Topology {
    /// Creates a topology with the [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html)
    /// of the local AS, which tells the topology the routers of the AS. The networks of the topology fetch the paths
    /// and the material to verify them from the endhost API.
    ///
    /// `url` is the URL of the endhost API, `https://<host>[:<port>]` (port 443 by default) or `http://<host>[:<port>]`
    /// (port 80 by default). The host is an IPv4 address, an IPv6 address in brackets, or a name. A path after the
    /// port, for an endhost API behind a proxy, prefixes the calls. `ia` is the local AS, or `None` if the endhost API
    /// serves only one AS.
    ///
    /// Returns [`Error::AddrInvalid`] for an invalid URL, [`Error::ControlServiceConnectFail`] if the name of the host
    /// has no address, cannot be looked up (for example without a DNS server), or the endhost API cannot be reached,
    /// or if the TLS handshake with an https endhost API fails, for example as its certificate cannot be verified,
    /// [`Error::FileNotFound`] if the CA certificates of the system cannot be read, [`Error::TopologyInvalid`] if the
    /// endhost API does not serve the AS, or serves several ASes and `ia` is `None`, or another error on failure.
    ///
    /// With an https URL, the library uses TLS 1.2 or 1.3, and verifies that the certificate of the endhost API is
    /// valid for the host of the URL, its name or IP address, with the CA certificates of the system: the PEM file of
    /// the environment variable `SSL_CERT_FILE` if it is set, or else the first bundle of the system that exists, such
    /// as `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt` or `/etc/ssl/cert.pem`. On the
    /// ESP32, which has no CA certificates for rustls, it returns [`Error::NotSupported`]: use
    /// [`Topology::from_endhost_api_with_ca`]. The certificates may be ECDSA (P-256 or P-384) or RSA (2048 to 8192
    /// bits) certificates.
    ///
    /// An http URL does not authenticate the endhost API, which must then be reached over a trusted network, such as
    /// the loopback interface of the host.
    pub fn from_endhost_api(url: &str, ia: Option<Ia>) -> Result<Topology> {
        from_endhost_api(url.as_bytes(), ia.unwrap_or(Ia(0)), None)
    }

    /// Creates a topology with the endhost API of the local AS, like [`Topology::from_endhost_api`], but verifies the
    /// certificate of an https endhost API with the CA certificates of a PEM file instead of those of the system, for
    /// example with the CA of a private PKI. The file, with one or more CA certificates, has the only trust anchors of
    /// the TLS connections to the endhost API, or is `None` for the CA certificates of the system. It is read once, and
    /// is not used for an http URL.
    ///
    /// Returns the errors of [`Topology::from_endhost_api`], and [`Error::FileNotFound`] if the file of an https URL
    /// cannot be read, or [`Error::TlsSetupFail`] if it has no valid certificate.
    pub fn from_endhost_api_with_ca(url: &str, ia: Option<Ia>, ca_file: Option<&Path>) -> Result<Topology> {
        from_endhost_api(url.as_bytes(), ia.unwrap_or(Ia(0)), ca_file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::endhost_api::mock_server::{MockReply, MockServer, underlays_response};

    const LIST_UNDERLAYS_PATH: &str = "/api/scion.endhost.v1.UnderlayService/ListUnderlays";

    fn ia(s: &str) -> Ia {
        Ia::parse(s).unwrap()
    }

    // Creates a topology from a mock server that answers with the underlays, over TLS with the test CA if it should
    fn create_topology_tls(ia: Option<Ia>, n_local_ases: usize, tls: bool) -> Result<Topology> {
        let request = proto::ListUnderlaysRequest { isd_as: ia.unwrap_or(Ia(0)).0 }.encode_to_vec();
        let reply = MockReply {
            request: Some(request),
            ..MockReply::new(LIST_UNDERLAYS_PATH, Some(underlays_response(n_local_ases)))
        };
        #[cfg(feature = "https")]
        let mock = if tls { MockServer::start_tls(vec![reply], "server.pem") } else { MockServer::start(vec![reply]) };
        #[cfg(not(feature = "https"))]
        let mock = MockServer::start(vec![reply]);
        let result = if tls {
            let ca_file = crate::control_plane::endhost_api::mock_server::tls_file("ca.pem");
            Topology::from_endhost_api_with_ca(&mock.url, ia, Some(&ca_file))
        } else {
            Topology::from_endhost_api(&mock.url, ia)
        };
        mock.stop();
        result
    }

    fn create_topology(ia: Option<Ia>, n_local_ases: usize) -> Result<Topology> {
        create_topology_tls(ia, n_local_ases, false)
    }

    // The endhost API over https, with the CA of its certificate
    #[cfg(feature = "https")]
    #[test]
    fn topology_over_https() {
        let topology = create_topology_tls(None, 1, true).unwrap();
        assert_eq!(topology.local_ia(), ia("1-ff00:0:111"));
        assert_eq!(topology.next_underlay_hop(2).unwrap(), "192.0.2.1:30042".parse().unwrap());
    }

    #[test]
    fn topology_of_the_only_local_as() {
        let topology = create_topology(None, 1).unwrap();

        assert_eq!(topology.local_ia(), ia("1-ff00:0:111"));
        assert_eq!(topology.local_addr_family, AddrFamily::Inet);
        assert_eq!(topology.next_underlay_hop(2).unwrap(), "192.0.2.1:30042".parse().unwrap());
        // The router of the other AS is not a next hop
        assert_eq!(topology.next_underlay_hop(3).unwrap_err(), Error::TopologyInvalid);
    }

    #[test]
    fn topology_of_one_of_several_local_ases() {
        let topology = create_topology(Some(ia("1-ff00:0:112")), 2).unwrap();

        assert_eq!(topology.local_ia(), ia("1-ff00:0:112"));
        assert_eq!(topology.local_addr_family, AddrFamily::Inet6);
    }

    #[test]
    fn topology_needs_a_local_as() {
        assert_eq!(create_topology(None, 2).unwrap_err(), Error::TopologyInvalid);
        assert_eq!(create_topology(Some(ia("1-ff00:0:113")), 1).unwrap_err(), Error::TopologyInvalid);
    }

    // Older endhost API servers send no local ASes: the AS of the routers is the local AS
    #[test]
    fn topology_without_local_ases() {
        let topology = create_topology(Some(ia("1-ff00:0:111")), 0).unwrap();
        assert_eq!(topology.local_ia(), ia("1-ff00:0:111"));
        assert_eq!(topology.next_underlay_hop(2).unwrap(), "192.0.2.1:30042".parse().unwrap());

        // The routers are of two ASes, so no AS is the only one
        assert_eq!(create_topology(None, 0).unwrap_err(), Error::TopologyInvalid);
        assert_eq!(create_topology(Some(ia("1-ff00:0:113")), 0).unwrap_err(), Error::TopologyInvalid);
    }
}
