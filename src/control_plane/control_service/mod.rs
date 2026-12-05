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

//! The control service as the API of the control plane: the requests of a network to the control service of its
//! local AS (gRPC over HTTP/2), together with the topology file that tells the address of the control service and
//! the bootstrapper that fetches it.

// DNS and HTTP are not available on every platform, csnet has no bootstrapper on the ESP32 either
#[cfg(not(target_os = "espidf"))]
pub mod bootstrapper;
pub mod grpc;
pub mod topology_file;

#[cfg(test)]
mod mock_control_service;

use std::net::SocketAddr;
use std::sync::Arc;

use prost::Message;

use crate::common::path_segment::SegmentType;
use crate::control_plane::{ControlPlane, Segments};
use crate::control_plane::network::Network;
use crate::control_plane::pki::cert_chain::CertChain;
use crate::control_plane::pki::trc::Trc;
use crate::control_plane::proto;
use crate::control_plane::segment::{SegmentList, segments_from_proto};
use crate::error::{Error, Result};
use crate::ia::Ia;

const SEGMENTS_PATH: &str = "/proto.control_plane.v1.SegmentLookupService/Segments";
const CHAINS_PATH: &str = "/proto.control_plane.v1.TrustMaterialService/Chains";
const TRC_PATH: &str = "/proto.control_plane.v1.TrustMaterialService/TRC";

/// The control service of the local AS at an address, which the topology of a topology file has as the API of the
/// control plane.
#[derive(Debug)]
pub(crate) struct ControlService {
    addr: SocketAddr,
}

impl ControlService {
    /// The control service at an address, as the API of the control plane of a topology.
    pub(crate) fn new(addr: SocketAddr) -> Arc<dyn ControlPlane> {
        Arc::new(ControlService { addr })
    }
}

/// The gRPC status code `UNKNOWN`, which the control service returns if there is no segment to a non-core AS.
const GRPC_STATUS_UNKNOWN: i32 = 2;

/// The segment requests that are needed to build the paths from a source AS to a destination AS. Each request is
/// a pair of source and destination.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SplitSegments {
    pub up: Option<(Ia, Ia)>,
    pub core: Option<(Ia, Ia)>,
    pub down: Option<(Ia, Ia)>,
}

/// Splits the segment request from a source AS to a destination AS into an UP segment request, a CORE segment
/// request and a DOWN segment request. Depending on the case, not all segments are needed.
///
/// Cases:
/// 1. Source and destination are in the same AS.
///    Result: empty path, we are in the same AS.
/// 2. Source and destination are Core ASes.
///    Result: `[(src to dst, CORE)]`
/// 3. Source and destination are in the same ISD. Only the source is a Core AS.
///    Result: `[(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 4. Source and destination are in the same ISD. Only the destination is a Core AS.
///    Result: `[(src to dst_wildcard, UP), (dst_wildcard to dst, CORE)]`
/// 5. Source and destination are in the same ISD. Neither are Core ASes.
///    Result: `[(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 6. Source and destination are not in the same ISD. Only the source is a Core AS.
///    Result: `[(src to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
/// 7. Source and destination are not in the same ISD. Only the destination is a Core AS.
///    Result: `[(src to src_wildcard, UP), (src_wildcard to dst, CORE)]`
/// 8. Source and destination are not in the same ISD. Neither are Core ASes.
///    Result: `[(src to src_wildcard, UP), (src_wildcard to dst_wildcard, CORE), (dst_wildcard to dst, DOWN)]`
pub fn split_segments(src: Ia, src_is_core: bool, dst: Ia, dst_is_core: bool) -> Result<SplitSegments> {
    if src == dst {
        // Case (1)
        return Ok(SplitSegments::default());
    }

    if src_is_core && dst_is_core {
        // Case (2)
        return Ok(SplitSegments { core: Some((src, dst)), ..Default::default() });
    }

    if src.isd() == dst.isd() {
        let wildcard = src.to_wildcard();
        if src_is_core {
            // Case (3), Optimizations not yet handled
            Ok(SplitSegments { core: Some((src, wildcard)), down: Some((wildcard, dst)), ..Default::default() })
        } else if dst_is_core {
            // Case (4), Optimizations not yet handled
            Ok(SplitSegments { up: Some((src, wildcard)), core: Some((wildcard, dst)), ..Default::default() })
        } else {
            // Case (5), Optimizations not yet handled
            Ok(SplitSegments {
                up: Some((src, wildcard)),
                core: Some((wildcard, wildcard)),
                down: Some((wildcard, dst)),
            })
        }
    } else if src_is_core {
        // Case (6)
        let dst_wildcard = dst.to_wildcard();
        Ok(SplitSegments { core: Some((src, dst_wildcard)), down: Some((dst_wildcard, dst)), ..Default::default() })
    } else if dst_is_core {
        // Case (7)
        let src_wildcard = src.to_wildcard();
        Ok(SplitSegments { up: Some((src, src_wildcard)), core: Some((src_wildcard, dst)), ..Default::default() })
    } else {
        // Case (8)
        let src_wildcard = src.to_wildcard();
        let dst_wildcard = dst.to_wildcard();
        Ok(SplitSegments {
            up: Some((src, src_wildcard)),
            core: Some((src_wildcard, dst_wildcard)),
            down: Some((dst_wildcard, dst)),
        })
    }
}

/// The error for a gRPC status code that is not 0. The status code is `None` if the control service did not send one.
fn grpc_status_to_error(status: Option<i32>) -> Error {
    match status {
        None => Error::ControlServiceRequestFail,
        Some(_) => Error::ControlServiceError,
    }
}

/// Calls a method of the control service with a request.
fn request(cs_addr: SocketAddr, path: &str, request: &impl Message) -> Result<grpc::Response> {
    grpc::unary_call(cs_addr, path, &request.encode_to_vec())
}

/// Calls a method of the control service, and decodes its answer if the call succeeded.
fn call<R: Message + Default>(cs_addr: SocketAddr, path: &str, req: &impl Message) -> Result<R> {
    let response = request(cs_addr, path, req)?;
    match response.status {
        Some(0) => R::decode(response.message.as_slice()).map_err(|_| Error::ControlServiceResponseInvalid),
        status => Err(grpc_status_to_error(status)),
    }
}

/// Looks up the path segments from a source AS to a destination AS at the control service of the local AS. If the
/// network has TRCs, the segments that cannot be verified against them are left out.
fn path_segments_lookup(cs_addr: SocketAddr, network: &Network, src: Ia, dst: Ia) -> Result<SegmentList> {
    let req = proto::SegmentsRequest { src_isd_as: src.0, dst_isd_as: dst.0 };
    let response: proto::SegmentsResponse = call(cs_addr, SEGMENTS_PATH, &req)?;

    // The response has the segments of one type
    let Some(entry) = response.segments.first() else {
        return Ok(SegmentList::empty(SegmentType::Unspecified));
    };
    let segment_type = match entry.key {
        1 => SegmentType::Up,
        2 => SegmentType::Down,
        3 => SegmentType::Core,
        _ => SegmentType::Unspecified,
    };
    let pb_segments = entry.value.as_ref().map(|v| v.segments.as_slice()).unwrap_or_default();
    Ok(SegmentList { segment_type, segments: segments_from_proto(network, pb_segments)? })
}

/// Determines whether the destination AS is a core AS by making a segment lookup.
///
/// 1. `src` and `dst` are in different ISDs: if a direct lookup `wildcard(src)->dst` succeeds, then `dst` is a core
///    AS, else it is not.
/// 2. `src` and `dst` are in the same ISD: a direct lookup `wildcard(src)->dst` should always succeed. If the type of
///    the segments is core, `dst` is a core AS, otherwise it is not. If there are no segments, `dst` is a core AS.
fn dst_core_check(cs_addr: SocketAddr, src: Ia, dst: Ia) -> Result<bool> {
    let single_isd = src.isd() == dst.isd();
    let req = proto::SegmentsRequest { src_isd_as: src.to_wildcard().0, dst_isd_as: dst.0 };
    let response = request(cs_addr, SEGMENTS_PATH, &req)?;

    if single_isd {
        if response.status != Some(0) {
            return Err(grpc_status_to_error(response.status));
        }
        let response = proto::SegmentsResponse::decode(response.message.as_slice())
            .map_err(|_| Error::ControlServiceResponseInvalid)?;
        match response.segments.first() {
            // segment type 3 == Core segment
            Some(entry) => Ok(entry.key == 3),
            // If it succeeds, i.e. status code 0, but has no segments, it has to be core. Non-core always needs at
            // least one segment otherwise it's disconnected, which can't be.
            None => Ok(true),
        }
    } else {
        match response.status {
            Some(0) => Ok(true),
            Some(GRPC_STATUS_UNKNOWN) => Ok(false),
            other => Err(grpc_status_to_error(other)),
        }
    }
}

impl ControlPlane for ControlService {
    fn fetch_segments(&self, network: &Network, src: Ia, dst: Ia) -> Result<Segments> {
        let src_is_core = network.topology.is_local_as_core();
        let dst_is_core = dst_core_check(self.addr, src, dst)?;
        let split = split_segments(src, src_is_core, dst, dst_is_core)?;

        let lookup = |request: Option<(Ia, Ia)>| match request {
            Some((from, to)) => path_segments_lookup(self.addr, network, from, to),
            None => Ok(SegmentList::empty(SegmentType::Unspecified)),
        };
        let ups = lookup(split.up)?;
        let cores = lookup(split.core)?;
        let downs = lookup(split.down)?;
        Ok(Segments { ups, cores, downs })
    }

    fn fetch_chain(&self, network: &Network, ia: Ia, subject_key_id: &[u8], now: i64) -> Result<CertChain> {
        let req = proto::ChainsRequest {
            isd_as: ia.0,
            subject_key_id: subject_key_id.to_vec(),
            date: Some(proto::Timestamp { seconds: now, nanos: 0 }),
        };
        let response: proto::ChainsResponse = call(self.addr, CHAINS_PATH, &req)?;
        response
            .chains
            .iter()
            .filter_map(|c| CertChain::parse(&c.as_cert, &c.ca_cert).ok())
            .find(|chain| network.verify_requested_chain(chain, ia, subject_key_id, now).is_ok())
            .ok_or(Error::CertChainUnverified)
    }

    fn fetch_trc(&self, _network: &Network, isd: u16, base: u64, serial: u64) -> Result<Trc> {
        let req = proto::TrcRequest { isd: u32::from(isd), base_number: base, serial };
        let response: proto::TrcResponse = call(self.addr, TRC_PATH, &req)?;
        // The control service answers with an empty TRC if it does not have the TRC
        if response.trc.is_empty() {
            return Err(Error::TrcInvalid);
        }
        Trc::parse(&response.trc)
    }

    fn control_service_addr(&self) -> Option<SocketAddr> {
        Some(self.addr)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::Write;
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener};
    use std::time::Duration;
    use std::sync::Arc;
    use std::thread;

    use super::mock_control_service::{MockControlService, MockGrpcReply};
    use super::*;
    use crate::addr::AddrFamily;
    use crate::control_plane::topology::Topology;
    use crate::common::path_segment::SegmentInfo;
    use crate::control_plane::path_metadata::LinkType;

    fn ia(s: &str) -> Ia {
        Ia::parse(s).unwrap()
    }

    /// A network of an AS whose control service is at an address.
    fn network(local_ia: Ia, cs_addr: SocketAddr) -> Network {
        Network::new(Arc::new(Topology {
            ia: local_ia,
            local_core: false,
            local_addr_family: AddrFamily::Inet,
            border_routers: Vec::new(),
            control_plane: ControlService::new(cs_addr),
        }))
    }

    fn lookup_at(cs_addr: SocketAddr, src: Ia, dst: Ia) -> Result<Vec<crate::common::path_segment::PathSegment>> {
        path_segments_lookup(cs_addr, &network(src, cs_addr), src, dst).map(|list| list.segments)
    }

    fn dst_core_check_at(cs_addr: SocketAddr, src: Ia, dst: Ia) -> Result<bool> {
        dst_core_check(cs_addr, src, dst)
    }

    #[test]
    fn split_segments_same_as() {
        let as_ = ia("1-ff00:0:110");
        assert_eq!(split_segments(as_, false, as_, false).unwrap(), SplitSegments::default());
    }

    // Case (2): both ASes are core, regardless of ISD - a single CORE segment.
    #[test]
    fn split_segments_both_core() {
        let src = ia("1-ff00:0:110");
        let dst = ia("1-ff00:0:120");
        let expected = SplitSegments { core: Some((src, dst)), ..Default::default() };
        assert_eq!(split_segments(src, true, dst, true).unwrap(), expected);
    }

    #[test]
    fn split_segments_same_isd_src_core() {
        let src = ia("1-ff00:0:110");
        let dst = ia("1-ff00:0:111");
        let wildcard = src.to_wildcard();
        let expected =
            SplitSegments { core: Some((src, wildcard)), down: Some((wildcard, dst)), ..Default::default() };
        assert_eq!(split_segments(src, true, dst, false).unwrap(), expected);
    }

    #[test]
    fn split_segments_same_isd_dst_core() {
        let src = ia("1-ff00:0:111");
        let dst = ia("1-ff00:0:110");
        let wildcard = src.to_wildcard();
        let expected =
            SplitSegments { up: Some((src, wildcard)), core: Some((wildcard, dst)), ..Default::default() };
        assert_eq!(split_segments(src, false, dst, true).unwrap(), expected);
    }

    #[test]
    fn split_segments_same_isd_neither_core() {
        let src = ia("1-ff00:0:111");
        let dst = ia("1-ff00:0:112");
        let wildcard = src.to_wildcard();
        let expected = SplitSegments {
            up: Some((src, wildcard)),
            core: Some((wildcard, wildcard)),
            down: Some((wildcard, dst)),
        };
        assert_eq!(split_segments(src, false, dst, false).unwrap(), expected);
    }

    #[test]
    fn split_segments_diff_isd_src_core() {
        let src = ia("1-ff00:0:110");
        let dst = ia("2-ff00:0:220");
        let dst_wildcard = dst.to_wildcard();
        let expected = SplitSegments {
            core: Some((src, dst_wildcard)),
            down: Some((dst_wildcard, dst)),
            ..Default::default()
        };
        assert_eq!(split_segments(src, true, dst, false).unwrap(), expected);
    }

    #[test]
    fn split_segments_diff_isd_dst_core() {
        let src = ia("1-ff00:0:111");
        let dst = ia("2-ff00:0:210");
        let src_wildcard = src.to_wildcard();
        let expected = SplitSegments {
            up: Some((src, src_wildcard)),
            core: Some((src_wildcard, dst)),
            ..Default::default()
        };
        assert_eq!(split_segments(src, false, dst, true).unwrap(), expected);
    }

    #[test]
    fn split_segments_diff_isd_neither_core() {
        let src = ia("1-ff00:0:110");
        let dst = ia("2-ff00:0:220");
        let src_wildcard = src.to_wildcard();
        let dst_wildcard = dst.to_wildcard();
        let expected = SplitSegments {
            up: Some((src, src_wildcard)),
            core: Some((src_wildcard, dst_wildcard)),
            down: Some((dst_wildcard, dst)),
        };
        assert_eq!(split_segments(src, false, dst, false).unwrap(), expected);
    }

    fn loopback_listener() -> (TcpListener, SocketAddr) {
        let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    fn assert_requests_fail(addr: SocketAddr, expected: Error) {
        let src = ia("1-ff00:0:111");
        let net = network(src, addr);
        assert_eq!(crate::control_plane::fetch_segments(&net, src, ia("1-ff00:0:112")).unwrap_err(), expected);
    }

    #[test]
    fn requests_control_service_not_reachable() {
        // Nothing listens on the port after the listening socket is closed.
        let (listener, addr) = loopback_listener();
        drop(listener);
        assert_requests_fail(addr, Error::ControlServiceConnectFail);
    }

    // Answers a connection with the reply (if any) and closes it.
    fn start_plain_control_service(listener: TcpListener, reply: Option<&'static [u8]>) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                if let Some(reply) = reply {
                    let _ = stream.write_all(reply);
                }
            }
        })
    }

    #[test]
    fn requests_control_service_closes_connection() {
        let (listener, addr) = loopback_listener();
        let handle = start_plain_control_service(listener, None);
        assert_requests_fail(addr, Error::ControlServiceRequestFail);
        handle.join().unwrap();
    }

    #[test]
    fn requests_control_service_sends_garbage() {
        let (listener, addr) = loopback_listener();
        let handle =
            start_plain_control_service(listener, Some(b"this is not http/2, it is some plain text of a server"));
        assert_requests_fail(addr, Error::ControlServiceRequestFail);
        handle.join().unwrap();
    }

    // ---- a control service that speaks gRPC ----

    struct GrpcReply {
        /// `None`: send no grpc-status at all.
        status: Option<i32>,
        message: Vec<u8>,
    }

    struct TestService {
        addr: SocketAddr,
    }

    // Answers each of a number of connections with the reply, and returns the requests
    fn start_grpc_control_service(reply: GrpcReply, connections: usize) -> (MockControlService, TestService) {
        let mock_reply = MockGrpcReply {
            grpc_status: reply.status,
            message: Some(reply.message),
            ..MockGrpcReply::new(SEGMENTS_PATH)
        };
        let mock = MockControlService::start(vec![mock_reply; connections]);
        let addr = mock.addr;
        (mock, TestService { addr })
    }

    // Stops the mock control service and returns the segment requests that it got
    fn stop(mock: MockControlService) -> Vec<proto::SegmentsRequest> {
        let requests = mock.requests.clone();
        mock.stop();
        let requests = requests.lock().unwrap();
        requests.iter().map(|r| proto::SegmentsRequest::decode(r.as_slice()).unwrap()).collect()
    }

    fn pb_hop_field(ingress: u64, egress: u64) -> proto::HopField {
        proto::HopField { ingress, egress, exp_time: 63, mac: vec![1, 2, 3, 4, 5, 6] }
    }

    fn pb_as_entry(local: Ia, next: Ia, ingress: u64, egress: u64) -> proto::AsEntry {
        let body = proto::AsEntrySignedBody {
            isd_as: local.0,
            next_isd_as: next.0,
            hop_entry: Some(proto::HopEntry { hop_field: Some(pb_hop_field(ingress, egress)), ingress_mtu: 1472 }),
            peer_entries: vec![proto::PeerEntry {
                peer_isd_as: ia("1-ff00:0:130").0,
                peer_interface: 7,
                peer_mtu: 1400,
                hop_field: Some(pb_hop_field(7, egress)),
            }],
            mtu: 1500,
            extensions: Some(proto::PathSegmentExtensions {
                static_info: Some(proto::StaticInfoExtension {
                    latency: Some(proto::LatencyInfo {
                        intra: [(1, 1_500_000)].into_iter().collect(),
                        inter: [(2, 250)].into_iter().collect(),
                    }),
                    bandwidth: Some(proto::BandwidthInfo {
                        intra: [(1, 1000)].into_iter().collect(),
                        inter: HashMap::new(),
                    }),
                    geo: [(
                        1,
                        proto::GeoCoordinates { latitude: 47.5, longitude: 8.25, address: "Zurich".to_string() },
                    )]
                    .into_iter()
                    .collect(),
                    link_type: [(2, 3)].into_iter().collect(),
                    internal_hops: [(1, 4)].into_iter().collect(),
                    note: "a note".to_string(),
                }),
            }),
        };
        let hb = proto::HeaderAndBodyInternal { header: vec![], body: body.encode_to_vec() };
        proto::AsEntry {
            signed: Some(proto::SignedMessage { header_and_body: hb.encode_to_vec(), signature: vec![] }),
        }
    }

    fn pb_response(key: i32, segments: usize) -> proto::SegmentsResponse {
        let info = proto::SegmentInformation { timestamp: 1_700_000_000, segment_id: 0x1234 };
        let segment = proto::PathSegment {
            segment_info: info.encode_to_vec(),
            as_entries: vec![
                pb_as_entry(ia("1-ff00:0:110"), ia("1-ff00:0:111"), 0, 5),
                pb_as_entry(ia("1-ff00:0:111"), Ia(0), 2, 0),
            ],
        };
        proto::SegmentsResponse {
            segments: vec![proto::SegmentsEntry {
                key,
                value: Some(proto::Segments { segments: vec![segment; segments] }),
            }],
        }
    }

    #[test]
    fn lookup_decodes_segments() {
        let (mock, service) = start_grpc_control_service(
            GrpcReply { status: Some(0), message: pb_response(1, 2).encode_to_vec() },
            1,
        );
        let src = ia("1-ff00:0:111");
        let dst = ia("1-ff00:0:110");
        let segments = lookup_at(service.addr, src, dst).unwrap();
        let requests = stop(mock);

        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0], proto::SegmentsRequest { src_isd_as: src.0, dst_isd_as: dst.0 });

        assert_eq!(segments.len(), 2);
        let seg = &segments[0];
        assert_eq!(seg.info, SegmentInfo { timestamp: 1_700_000_000, segment_id: 0x1234 });
        assert_eq!(seg.as_entries.len(), 2);
        let entry = &seg.as_entries[0];
        assert_eq!(entry.local, ia("1-ff00:0:110"));
        assert_eq!(entry.next, ia("1-ff00:0:111"));
        assert_eq!(entry.mtu, 1500);
        assert_eq!(entry.hop_entry.ingress_mtu, 1472);
        assert_eq!(entry.hop_entry.hop_field.cons_egress, 5);
        assert_eq!(entry.hop_entry.hop_field.exp_time, 63);
        assert_eq!(entry.hop_entry.hop_field.mac, [1, 2, 3, 4, 5, 6]);
        assert_eq!(entry.peer_entries.len(), 1);
        assert_eq!(entry.peer_entries[0].peer, ia("1-ff00:0:130"));
        assert_eq!(entry.peer_entries[0].peer_interface, 7);
        assert_eq!(entry.peer_entries[0].peer_mtu, 1400);

        let info = entry.extensions.static_info.as_ref().unwrap();
        let latency = info.latency.as_ref().unwrap();
        assert_eq!(latency.intra[&1], Duration::new(1, 500_000_000));
        assert_eq!(latency.inter[&2], Duration::from_micros(250));
        assert_eq!(info.bandwidth.as_ref().unwrap().intra[&1], 1000);
        assert_eq!(info.geo[&1].address.as_deref(), Some("Zurich"));
        assert_eq!(info.geo[&1].latitude, 47.5);
        assert_eq!(info.link_type[&2], LinkType::OpenNet);
        assert_eq!(info.internal_hops[&1], 4);
        assert_eq!(info.note.as_deref(), Some("a note"));
    }

    #[test]
    fn lookup_without_segments_is_empty() {
        let (mock, service) =
            start_grpc_control_service(GrpcReply { status: Some(0), message: Vec::new() }, 1);
        let segments = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap();
        stop(mock);
        assert!(segments.is_empty());
    }

    #[test]
    fn lookup_grpc_error_status() {
        let (mock, service) = start_grpc_control_service(GrpcReply { status: Some(2), message: Vec::new() }, 1);
        let err = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap_err();
        stop(mock);
        assert_eq!(err, Error::ControlServiceError);
    }

    #[test]
    fn lookup_without_grpc_status() {
        let (mock, service) = start_grpc_control_service(GrpcReply { status: None, message: Vec::new() }, 1);
        let err = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap_err();
        stop(mock);
        assert_eq!(err, Error::ControlServiceRequestFail);
    }

    #[test]
    fn lookup_invalid_response() {
        let (mock, service) =
            start_grpc_control_service(GrpcReply { status: Some(0), message: vec![0xff, 0xff, 0xff] }, 1);
        let err = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap_err();
        stop(mock);
        assert_eq!(err, Error::ControlServiceResponseInvalid);
    }

    #[test]
    fn dst_core_check_same_isd() {
        for (key, expected) in [(3, true), (1, false), (2, false)] {
            let (mock, service) = start_grpc_control_service(
                GrpcReply { status: Some(0), message: pb_response(key, 1).encode_to_vec() },
                1,
            );
            let core = dst_core_check_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap();
            let requests = stop(mock);
            assert_eq!(core, expected);
            // The lookup is done from the wildcard of the source.
            assert_eq!(requests[0].src_isd_as, ia("1-ff00:0:111").to_wildcard().0);
        }
    }

    #[test]
    fn dst_core_check_same_isd_no_segments_is_core() {
        let (mock, service) = start_grpc_control_service(GrpcReply { status: Some(0), message: Vec::new() }, 1);
        let core = dst_core_check_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap();
        stop(mock);
        assert!(core);
    }

    #[test]
    fn dst_core_check_different_isd() {
        for (status, expected) in [(0, Ok(true)), (2, Ok(false)), (5, Err(Error::ControlServiceError))] {
            let (mock, service) = start_grpc_control_service(GrpcReply { status: Some(status), message: Vec::new() }, 1);
            let result = dst_core_check_at(service.addr, ia("1-ff00:0:111"), ia("2-ff00:0:210"));
            stop(mock);
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn gzip_messages_are_decompressed() {
        // gzip of "hello hello hello hello", made with `gzip -9 -n`.
        let gz: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x57, 0xc8,
            0x40, 0x27, 0x01, 0xe3, 0x51, 0x3d, 0x8d, 0x17, 0x00, 0x00, 0x00,
        ];
        let mut framed = vec![1u8];
        framed.extend_from_slice(&(gz.len() as u32).to_be_bytes());
        framed.extend_from_slice(gz);
        assert_eq!(grpc::decode_message(&framed).unwrap(), b"hello hello hello hello");

        // A compressed message that is not gzip is invalid.
        let mut framed = vec![1u8, 0, 0, 0, 3];
        framed.extend_from_slice(&[1, 2, 3]);
        assert_eq!(grpc::decode_message(&framed).unwrap_err(), Error::ControlServiceResponseInvalid);
    }

    // ---- the requests of csnet's test_control_service.c, with the mock control service ----

    const GRPC_UNKNOWN: i32 = 2;
    const GRPC_UNAVAILABLE: i32 = 14;
    const CORE_SEGMENT: i32 = 3;

    fn segments_request(src: Ia, dst: Ia) -> Option<Vec<u8>> {
        Some(proto::SegmentsRequest { src_isd_as: src.0, dst_isd_as: dst.0 }.encode_to_vec())
    }

    fn segments_reply(request: Option<Vec<u8>>, grpc_status: i32) -> MockGrpcReply {
        MockGrpcReply { request, grpc_status: Some(grpc_status), ..MockGrpcReply::new(SEGMENTS_PATH) }
    }

    fn fetch(cs: &MockControlService, dst: &str) -> Result<Segments> {
        let src = ia("1-ff00:0:111");
        crate::control_plane::fetch_segments(&network(src, cs.addr), src, ia(dst))
    }

    fn num_segments(segments: &Segments) -> usize {
        segments.ups.segments.len() + segments.cores.segments.len() + segments.downs.segments.len()
    }

    #[test]
    fn fetch_segments_to_other_isd() {
        let src = ia("1-ff00:0:111");
        let dst = ia("2-ff00:0:211");
        let (src_wildcard, dst_wildcard) = (src.to_wildcard(), dst.to_wildcard());
        let cs = MockControlService::start(vec![
            // The destination is not a core AS
            segments_reply(segments_request(src_wildcard, dst), GRPC_UNKNOWN),
            segments_reply(segments_request(src, src_wildcard), 0),
            segments_reply(segments_request(src_wildcard, dst_wildcard), 0),
            segments_reply(segments_request(dst_wildcard, dst), 0),
        ]);
        let segments = fetch(&cs, "2-ff00:0:211");
        cs.stop();
        assert_eq!(num_segments(&segments.unwrap()), 0);
    }

    #[test]
    fn fetch_segments_to_core_as() {
        let src = ia("1-ff00:0:111");
        let dst = ia("1-ff00:0:120");
        let wildcard = src.to_wildcard();
        let response = proto::SegmentsResponse {
            segments: vec![proto::SegmentsEntry { key: CORE_SEGMENT, value: Some(proto::Segments::default()) }],
        };
        let cs = MockControlService::start(vec![
            MockGrpcReply {
                message: Some(response.encode_to_vec()),
                gzip: true,
                ..segments_reply(segments_request(wildcard, dst), 0)
            },
            segments_reply(segments_request(src, wildcard), 0),
            segments_reply(segments_request(wildcard, dst), 0),
        ]);
        let segments = fetch(&cs, "1-ff00:0:120");
        cs.stop();
        assert_eq!(num_segments(&segments.unwrap()), 0);
    }

    #[test]
    fn fetch_segments_error() {
        let cs = MockControlService::start(vec![
            segments_reply(None, GRPC_UNKNOWN),
            segments_reply(None, GRPC_UNAVAILABLE),
        ]);
        let result = fetch(&cs, "2-ff00:0:211");
        cs.stop();
        assert_eq!(result.unwrap_err(), Error::ControlServiceError);
    }

    #[test]
    fn fetch_segments_control_service_gone() {
        let cs = MockControlService::start(vec![segments_reply(None, GRPC_UNKNOWN)]);
        let result = fetch(&cs, "2-ff00:0:211");
        cs.stop();
        assert_eq!(result.unwrap_err(), Error::ControlServiceConnectFail);
    }

    #[test]
    fn fetch_segments_invalid_answer() {
        let cs = MockControlService::start(vec![
            segments_reply(None, GRPC_UNKNOWN),
            MockGrpcReply { message: Some(vec![0xff, 0xff, 0xff]), ..segments_reply(None, 0) },
        ]);
        let result = fetch(&cs, "2-ff00:0:211");
        cs.stop();
        assert_eq!(result.unwrap_err(), Error::ControlServiceResponseInvalid);
    }

    #[test]
    fn fetch_chain_of_as() {
        use crate::control_plane::pki::cert_chain::tests::{VALID_TIME, chain, fixture};

        let response = proto::ChainsResponse {
            chains: vec![proto::Chain {
                as_cert: fixture("ISD1-ASff00_0_133.as.crt"),
                ca_cert: fixture("ISD1-ASff00_0_133.ca.crt"),
            }],
        };
        let reply = MockGrpcReply { message: Some(response.encode_to_vec()), ..MockGrpcReply::new(CHAINS_PATH) };
        let cs = MockControlService::start(vec![reply.clone(), reply]);
        let net = network(ia("1-ff00:0:111"), cs.addr);
        net.load_trcs(&format!("{}/tests/testdata/trcs", env!("CARGO_MANIFEST_DIR"))).unwrap();

        let expected = chain();
        let fetched = crate::control_plane::fetch_chain(&net, expected.ia, expected.as_cert.subject_key_id(), VALID_TIME);
        // Another subject key ID
        let other = crate::control_plane::fetch_chain(&net, expected.ia, &[1, 2, 3], VALID_TIME);
        cs.stop();

        assert_eq!(fetched.unwrap().ia, expected.ia);
        assert_eq!(other.unwrap_err(), Error::CertChainUnverified);
    }

    #[test]
    fn fetch_trc_of_isd() {
        use crate::control_plane::pki::cert_chain::tests::fixture;

        let request = proto::TrcRequest { isd: 1, base_number: 1, serial: 1 }.encode_to_vec();
        let response = proto::TrcResponse { trc: fixture("ISD1-B1-S1.trc") }.encode_to_vec();
        let cs = MockControlService::start(vec![
            MockGrpcReply { request: Some(request), message: Some(response), ..MockGrpcReply::new(TRC_PATH) },
            // The control service does not have the TRC, and answers with an empty one
            MockGrpcReply::new(TRC_PATH),
            // The control service does not implement the request
            MockGrpcReply::new("/proto.control_plane.v1.TrustMaterialService/Other"),
        ]);
        let net = network(ia("1-ff00:0:111"), cs.addr);

        let fetched = crate::control_plane::fetch_trc(&net, 1, 1, 1);
        let missing = crate::control_plane::fetch_trc(&net, 1, 1, 2);
        let unimplemented = crate::control_plane::fetch_trc(&net, 1, 1, 3);
        cs.stop();

        let fetched = fetched.unwrap();
        assert_eq!((fetched.isd, fetched.base, fetched.serial), (1, 1, 1));
        assert_eq!(missing.unwrap_err(), Error::TrcInvalid);
        assert_eq!(unimplemented.unwrap_err(), Error::ControlServiceError);
    }
}
