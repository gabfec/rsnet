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

//! The [SCION endhost API](https://docs.scion.org/en/latest/dev/design/endhost-api.html) as the API of the control
//! plane: a network fetches the segments, the certificate chains and the TRCs with unary ConnectRPC calls over
//! HTTP/1.1, without TLS, and the topology of the endhost API ([`Topology::from_endhost_api`]) has the routers of the
//! local AS.
//!
//! [`Topology::from_endhost_api`]: crate::control_plane::topology::Topology::from_endhost_api

pub mod connectrpc;
mod topology_api;

pub(crate) use topology_api::from_endhost_api;

#[cfg(test)]
mod mock_server;

use prost::Message;

use crate::common::path_segment::SegmentType;
use crate::control_plane::network::Network;
use crate::control_plane::pki::cert_chain::CertChain;
use crate::control_plane::pki::trc::Trc;
use crate::control_plane::proto;
use crate::control_plane::segment::{SegmentList, segments_from_proto};
use crate::control_plane::{ControlPlane, Segments};
use crate::error::{Error, Result};
use crate::ia::Ia;

use connectrpc::Server;

const LIST_SEGMENTS_PROCEDURE: &str = "/scion.endhost.v1.SegmentsService/ListSegments";
const LIST_CHAINS_PROCEDURE: &str = "/scion.endhost.v1.TrustService/ListChains";
const GET_TRC_PROCEDURE: &str = "/scion.endhost.v1.TrustService/GetTrc";

/// The endhost API of the local AS at a server, which the topology of the endhost API has as the API of the control
/// plane.
#[derive(Debug)]
pub(crate) struct EndhostApi {
    server: Server,
}

/// Calls a procedure of the endhost API with a request, and decodes its response.
fn call<R: Message + Default>(server: &Server, procedure: &str, request: &impl Message) -> Result<R> {
    let response = connectrpc::call(server, procedure, &request.encode_to_vec())?;
    R::decode(response.as_slice()).map_err(|_| Error::ControlServiceResponseInvalid)
}

/// Converts the segments of a type of a response.
fn segment_list(network: &Network, pb_segments: &[proto::PathSegment], segment_type: SegmentType) -> Result<SegmentList> {
    if pb_segments.is_empty() {
        return Ok(SegmentList::empty(segment_type));
    }
    Ok(SegmentList { segment_type, segments: segments_from_proto(network, pb_segments)? })
}

impl ControlPlane for EndhostApi {
    fn fetch_segments(&self, network: &Network, src: Ia, dst: Ia) -> Result<Segments> {
        // Each page has the segments of complete paths, the first page those of the most desirable ones
        let request = proto::ListSegmentsRequest { src_isd_as: src.0, dst_isd_as: dst.0, ..Default::default() };
        let response: proto::ListSegmentsResponse = call(&self.server, LIST_SEGMENTS_PROCEDURE, &request)?;

        let ups = segment_list(network, &response.up_segments, SegmentType::Up)?;
        let cores = segment_list(network, &response.core_segments, SegmentType::Core)?;
        let downs = segment_list(network, &response.down_segments, SegmentType::Down)?;
        Ok(Segments { ups, cores, downs })
    }

    fn fetch_chain(&self, network: &Network, ia: Ia, subject_key_id: &[u8], now: i64) -> Result<CertChain> {
        // The chains that are valid now
        let request = proto::ListChainsRequest {
            subjects: vec![proto::Subject { isd_as: ia.0, subject_key_id: subject_key_id.to_vec() }],
            at_least_valid_until: now as u32,
            at_least_valid_since: now as u32,
            ..Default::default()
        };
        let response: proto::ListChainsResponse = call(&self.server, LIST_CHAINS_PROCEDURE, &request)?;
        response
            .chains
            .iter()
            .filter_map(|c| CertChain::parse(&c.as_cert, &c.ca_cert).ok())
            .find(|chain| network.verify_requested_chain(chain, ia, subject_key_id, now).is_ok())
            .ok_or(Error::CertChainUnverified)
    }

    fn fetch_trc(&self, _network: &Network, isd: u16, base: u64, serial: u64) -> Result<Trc> {
        let request = proto::GetTrcRequest { isd: u32::from(isd), base, serial };
        let response: proto::GetTrcResponse = call(&self.server, GET_TRC_PROCEDURE, &request)?;
        // The endhost API answers with an empty response if it does not have the TRC
        if response.trc.is_empty() {
            return Err(Error::TrcInvalid);
        }
        Trc::parse(&response.trc)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::mock_server::{MockReply, MockServer, ok_response, underlays_response};
    use super::*;
    use crate::control_plane::pki::cert_chain::tests::{VALID_TIME, chain, fixture};
    use crate::control_plane::topology::Topology;
    use crate::control_plane::{fetch_chain, fetch_segments, fetch_trc};

    const LIST_UNDERLAYS_PATH: &str = "/api/scion.endhost.v1.UnderlayService/ListUnderlays";
    const LIST_SEGMENTS_PATH: &str = "/api/scion.endhost.v1.SegmentsService/ListSegments";
    const LIST_CHAINS_PATH: &str = "/api/scion.endhost.v1.TrustService/ListChains";
    const GET_TRC_PATH: &str = "/api/scion.endhost.v1.TrustService/GetTrc";

    // The TRCs of ISD 1 and 2, see network_trcs.rs
    fn trc_dir() -> String {
        format!("{}/tests/testdata/trcs", env!("CARGO_MANIFEST_DIR"))
    }

    fn ia(s: &str) -> Ia {
        Ia::parse(s).unwrap()
    }

    // Creates a topology and its network from a mock server that answers with the underlays and then with the other
    // responses
    fn create_network(replies: Vec<MockReply>) -> (MockServer, Network) {
        let mut all_replies = vec![MockReply::new(LIST_UNDERLAYS_PATH, Some(underlays_response(false)))];
        all_replies.extend(replies);
        let mock = MockServer::start(all_replies, false);

        let topology = Topology::from_endhost_api(&mock.url, None).unwrap();
        (mock, Network::new(Arc::new(topology)))
    }

    #[test]
    fn fetch_no_segments() {
        let body = proto::ListSegmentsResponse::default().encode_to_vec();
        let (mock, net) = create_network(vec![MockReply::new(LIST_SEGMENTS_PATH, Some(ok_response(&body)))]);

        let segments = fetch_segments(&net, net.topology.ia, ia("2-ff00:0:211"));
        mock.stop();

        let segments = segments.unwrap();
        assert!(segments.ups.segments.is_empty());
        assert!(segments.cores.segments.is_empty());
        assert!(segments.downs.segments.is_empty());
    }

    #[test]
    fn fetch_segments_error() {
        let error = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_vec();
        let (mock, net) = create_network(vec![MockReply::new(LIST_SEGMENTS_PATH, Some(error))]);

        let result = fetch_segments(&net, net.topology.ia, ia("2-ff00:0:211"));
        mock.stop();
        assert_eq!(result.unwrap_err(), Error::ControlServiceError);
    }

    // Answers ListChains with the chain of 1-ff00:0:133
    #[test]
    fn fetch_chain_of_as() {
        let pb_chain = proto::EndhostChain {
            subject: None,
            as_cert: fixture("ISD1-ASff00_0_133.as.crt"),
            ca_cert: fixture("ISD1-ASff00_0_133.ca.crt"),
        };
        let body = proto::ListChainsResponse { chains: vec![pb_chain], next_page_token: Vec::new() }.encode_to_vec();
        let response = ok_response(&body);
        let (mock, net) = create_network(vec![
            MockReply::new(LIST_CHAINS_PATH, Some(response.clone())),
            MockReply::new(LIST_CHAINS_PATH, Some(response)),
        ]);
        net.load_trcs(&trc_dir()).unwrap();

        let expected = chain();
        let fetched = fetch_chain(&net, expected.ia, expected.as_cert.subject_key_id(), VALID_TIME);
        // Another subject key ID
        let other = fetch_chain(&net, expected.ia, &[1, 2, 3], VALID_TIME);
        mock.stop();

        assert_eq!(fetched.unwrap().ia, expected.ia);
        assert_eq!(other.unwrap_err(), Error::CertChainUnverified);
    }

    #[test]
    fn fetch_trc_of_isd() {
        let body = proto::GetTrcResponse { trc: fixture("ISD1-B1-S1.trc") }.encode_to_vec();
        let empty_body = proto::GetTrcResponse::default().encode_to_vec();
        let (mock, net) = create_network(vec![
            MockReply::new(GET_TRC_PATH, Some(ok_response(&body))),
            MockReply::new(GET_TRC_PATH, Some(ok_response(&empty_body))),
        ]);

        let fetched = fetch_trc(&net, 1, 1, 1);
        // The endhost API does not have the TRC
        let missing = fetch_trc(&net, 1, 1, 2);
        mock.stop();

        let fetched = fetched.unwrap();
        assert_eq!((fetched.isd, fetched.base, fetched.serial), (1, 1, 1));
        assert_eq!(missing.unwrap_err(), Error::TrcInvalid);
    }
}
