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
//! HTTP/1.1, over TLS for an https URL, and the topology of the endhost API ([`Topology::from_endhost_api`]) has the
//! routers of the local AS.
//!
//! [`Topology::from_endhost_api`]: crate::control_plane::topology::Topology::from_endhost_api

pub mod connectrpc;
#[cfg(feature = "https")]
pub mod tls;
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
    // responses, over TLS with the test CA if it should
    fn create_network_tls(replies: Vec<MockReply>, tls: bool) -> (MockServer, Network) {
        // The topology asks for the underlays of all the local ASes
        let request = proto::ListUnderlaysRequest::default().encode_to_vec();
        let underlays =
            MockReply { request: Some(request), ..MockReply::new(LIST_UNDERLAYS_PATH, Some(underlays_response(false))) };
        let mut all_replies = vec![underlays];
        all_replies.extend(replies);
        #[cfg(feature = "https")]
        let mock = if tls { MockServer::start_tls(all_replies, "server.pem") } else { MockServer::start(all_replies) };
        #[cfg(not(feature = "https"))]
        let mock = {
            let _ = tls;
            MockServer::start(all_replies)
        };

        let ca_file = super::mock_server::tls_file("ca.pem");
        let topology = Topology::from_endhost_api_with_ca(&mock.url, None, Some(&ca_file)).unwrap();
        (mock, Network::new(Arc::new(topology)))
    }

    fn create_network(replies: Vec<MockReply>) -> (MockServer, Network) {
        create_network_tls(replies, false)
    }

    // A reply that expects a request message
    fn expect(path: &str, request: &impl Message, response: Vec<u8>) -> MockReply {
        MockReply { request: Some(request.encode_to_vec()), ..MockReply::new(path, Some(response)) }
    }

    fn segments_request(src: Ia, dst: Ia) -> proto::ListSegmentsRequest {
        proto::ListSegmentsRequest { src_isd_as: src.0, dst_isd_as: dst.0, ..Default::default() }
    }

    fn chains_request(ia: Ia, subject_key_id: &[u8]) -> proto::ListChainsRequest {
        proto::ListChainsRequest {
            subjects: vec![proto::Subject { isd_as: ia.0, subject_key_id: subject_key_id.to_vec() }],
            at_least_valid_since: VALID_TIME as u32,
            at_least_valid_until: VALID_TIME as u32,
            ..Default::default()
        }
    }

    #[test]
    fn fetch_no_segments() {
        let body = proto::ListSegmentsResponse::default().encode_to_vec();
        let request = segments_request(ia("1-ff00:0:111"), ia("2-ff00:0:211"));
        let (mock, net) = create_network(vec![expect(LIST_SEGMENTS_PATH, &request, ok_response(&body))]);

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
        let request = segments_request(ia("1-ff00:0:111"), ia("2-ff00:0:211"));
        let (mock, net) = create_network(vec![expect(LIST_SEGMENTS_PATH, &request, error)]);

        let result = fetch_segments(&net, net.topology.ia, ia("2-ff00:0:211"));
        mock.stop();
        assert_eq!(result.unwrap_err(), Error::ControlServiceError);
    }

    // The signed body of an AS entry, with a hop entry
    fn as_entry_body(ia: Ia, next_ia: Ia, hop_entry: Option<proto::HopEntry>) -> proto::AsEntrySignedBody {
        proto::AsEntrySignedBody {
            isd_as: ia.0,
            next_isd_as: next_ia.0,
            hop_entry,
            peer_entries: Vec::new(),
            mtu: 1472,
            extensions: None,
        }
    }

    // Packs the signed body of the AS entry of a segment
    fn pack_as_entry(segment: &mut proto::PathSegment, body: &proto::AsEntrySignedBody) {
        let header_and_body = proto::HeaderAndBodyInternal { header: Vec::new(), body: body.encode_to_vec() };
        let signed = proto::SignedMessage { header_and_body: header_and_body.encode_to_vec(), signature: Vec::new() };
        segment.as_entries = vec![proto::AsEntry { signed: Some(signed) }];
    }

    // A hop entry whose hop field has a MAC
    fn hop_entry(mac: Vec<u8>) -> proto::HopEntry {
        let hop_field = proto::HopField { ingress: 0, egress: 1, exp_time: 63, mac };
        proto::HopEntry { hop_field: Some(hop_field), ingress_mtu: 0 }
    }

    // A path segment with one AS entry, whose segment ID tells the segments apart
    fn segment(segment_id: u16, ia: Ia, next_ia: Ia) -> proto::PathSegment {
        let info = proto::SegmentInformation { timestamp: 1, segment_id: u32::from(segment_id) };
        let mut segment = proto::PathSegment { segment_info: info.encode_to_vec(), as_entries: Vec::new() };
        pack_as_entry(&mut segment, &as_entry_body(ia, next_ia, Some(hop_entry(vec![1, 2, 3, 4, 5, 6]))));
        segment
    }

    // Checks that a list has the one segment of a type and an AS
    fn assert_segments(segments: &SegmentList, segment_type: SegmentType, segment_id: u16, ia: Ia) {
        assert_eq!(segments.segment_type, segment_type);
        assert_eq!(segments.segments.len(), 1);
        assert_eq!(segments.segments[0].info.segment_id, segment_id);
        assert_eq!(segments.segments[0].as_entries.len(), 1);
        assert_eq!(segments.segments[0].as_entries[0].local, ia);
    }

    // Fetches the segments from src to dst from a mock endhost API that answers with a response, over https if tls is
    // set
    fn fetch_mock_segments(response: &proto::ListSegmentsResponse, tls: bool, src: Ia, dst: Ia) -> Segments {
        let reply = expect(LIST_SEGMENTS_PATH, &segments_request(src, dst), ok_response(&response.encode_to_vec()));
        let (mock, net) = create_network_tls(vec![reply], tls);
        let segments = fetch_segments(&net, src, dst);
        mock.stop();
        segments.unwrap()
    }

    // The up, core and down segments of a response keep their types, see the SegmentType of seg.proto
    #[test]
    fn fetch_up_core_and_down_segments() {
        up_core_and_down_segments(false);
    }

    // The same over https, with the CA of the certificate of the endhost API
    #[cfg(feature = "https")]
    #[test]
    fn fetch_segments_over_https() {
        up_core_and_down_segments(true);
    }

    fn up_core_and_down_segments(tls: bool) {
        // A path from src through the core ASes core_1 and core_2 to dst
        let src = ia("1-ff00:0:111");
        let core_1 = ia("1-ff00:0:110");
        let core_2 = ia("2-ff00:0:210");
        let dst = ia("2-ff00:0:211");

        // A segment starts at a core AS, and its ID tells it apart from the others
        let response = proto::ListSegmentsResponse {
            up_segments: vec![segment(0x1111, core_1, src)],
            core_segments: vec![segment(0x2222, core_2, core_1)],
            down_segments: vec![segment(0x3333, core_2, dst)],
            next_page_token: Vec::new(),
        };
        let segments = fetch_mock_segments(&response, tls, src, dst);

        // Each list has the segment of its type
        assert_segments(&segments.ups, SegmentType::Up, 0x1111, core_1);
        assert_segments(&segments.cores, SegmentType::Core, 0x2222, core_2);
        assert_segments(&segments.downs, SegmentType::Down, 0x3333, core_2);
    }

    // A malformed segment, which a network without TRCs does not verify, is left out, and the other segments are kept
    #[test]
    fn fetch_malformed_segments() {
        let src = ia("1-ff00:0:111");
        let core_1 = ia("1-ff00:0:110");
        let dst = ia("2-ff00:0:211");

        // A well-formed up segment
        let good = segment(0x1111, core_1, src);

        // An up segment whose hop field has a MAC longer than the 6 bytes of a MAC
        let mut long_mac = segment(0x2222, core_1, src);
        pack_as_entry(&mut long_mac, &as_entry_body(core_1, src, Some(hop_entry(vec![0; 64]))));

        // An up segment whose segment information is not a protobuf message
        let mut no_info = segment(0x3333, core_1, src);
        no_info.segment_info = vec![0xff; 32];

        // A down segment whose AS entry has no hop field
        let mut no_hop_field = segment(0x4444, core_1, dst);
        pack_as_entry(&mut no_hop_field, &as_entry_body(core_1, dst, None));

        // The good segment is between two malformed up segments
        let response = proto::ListSegmentsResponse {
            up_segments: vec![long_mac, good, no_info],
            core_segments: Vec::new(),
            down_segments: vec![no_hop_field],
            next_page_token: Vec::new(),
        };
        let segments = fetch_mock_segments(&response, false, src, dst);

        // Only the good segment is left
        assert_segments(&segments.ups, SegmentType::Up, 0x1111, core_1);
        assert!(segments.cores.segments.is_empty());
        assert!(segments.downs.segments.is_empty());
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
        let expected = chain();
        let (mock, net) = create_network(vec![
            expect(LIST_CHAINS_PATH, &chains_request(expected.ia, expected.as_cert.subject_key_id()), response.clone()),
            expect(LIST_CHAINS_PATH, &chains_request(expected.ia, &[1, 2, 3]), response),
        ]);
        net.load_trcs(&trc_dir()).unwrap();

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
            expect(GET_TRC_PATH, &proto::GetTrcRequest { isd: 1, base: 1, serial: 1 }, ok_response(&body)),
            expect(GET_TRC_PATH, &proto::GetTrcRequest { isd: 1, base: 1, serial: 2 }, ok_response(&empty_body)),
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
