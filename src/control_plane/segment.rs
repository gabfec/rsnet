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

//! Path segments: which segments are needed for a path and how to look them up at the control service.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use prost::Message;

use crate::common::as_entry::{
    AsEntry, BandwidthInfo, HopEntry, LatencyInfo, PathSegmentExtensions, PeerEntry, StaticInfoExtension,
};
use crate::common::hop_field::{HopField, MAC_LEN};
use crate::common::path_segment::{PathSegment, SegmentInfo, SegmentType};
use crate::control_plane::grpc;
use crate::control_plane::network::Network;
use crate::control_plane::network_trcs;
use crate::control_plane::path_metadata::{GeoCoordinates, LinkType};
use crate::control_plane::pki::cert_chain::CertChain;
use crate::control_plane::proto;
use crate::control_plane::topology::Topology;
use crate::error::{Error, Result};
use crate::ia::Ia;

const SEGMENTS_PATH: &str = "/proto.control_plane.v1.SegmentLookupService/Segments";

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

fn hop_field_from_proto(pb: Option<&proto::HopField>) -> Result<HopField> {
    let pb = pb.ok_or(Error::ControlServiceResponseInvalid)?;
    let mut mac = [0u8; MAC_LEN];
    let n = pb.mac.len().min(MAC_LEN);
    mac[..n].copy_from_slice(&pb.mac[..n]);
    Ok(HopField {
        ingress_router_alert: false,
        egress_router_alert: false,
        exp_time: pb.exp_time as u8,
        cons_ingress: pb.ingress as u16,
        cons_egress: pb.egress as u16,
        mac,
    })
}

fn static_info_from_proto(pb: proto::StaticInfoExtension) -> StaticInfoExtension {
    let micros = |m: HashMap<u64, u32>| -> HashMap<u64, Duration> {
        m.into_iter().map(|(k, v)| (k, Duration::from_micros(u64::from(v)))).collect()
    };
    StaticInfoExtension {
        latency: pb.latency.map(|l| LatencyInfo { intra: micros(l.intra), inter: micros(l.inter) }),
        bandwidth: pb.bandwidth.map(|b| BandwidthInfo { intra: b.intra, inter: b.inter }),
        geo: pb
            .geo
            .into_iter()
            .map(|(k, g)| {
                let address = if g.address.is_empty() { None } else { Some(g.address) };
                (k, GeoCoordinates { latitude: g.latitude, longitude: g.longitude, address })
            })
            .collect(),
        link_type: pb
            .link_type
            .into_iter()
            .map(|(k, v)| {
                let t = match v {
                    1 => LinkType::Direct,
                    2 => LinkType::MultiHop,
                    3 => LinkType::OpenNet,
                    _ => LinkType::Unspecified,
                };
                (k, t)
            })
            .collect(),
        internal_hops: pb.internal_hops,
        note: if pb.note.is_empty() { None } else { Some(pb.note) },
    }
}

fn as_entry_from_proto(pb: &proto::AsEntry) -> Result<AsEntry> {
    let invalid = |_| Error::ControlServiceResponseInvalid;
    let signed = pb.signed.as_ref().ok_or(Error::ControlServiceResponseInvalid)?;
    // TODO signature verification
    let header_and_body = proto::HeaderAndBodyInternal::decode(signed.header_and_body.as_slice()).map_err(invalid)?;
    let body = proto::AsEntrySignedBody::decode(header_and_body.body.as_slice()).map_err(invalid)?;

    let hop_entry = body.hop_entry.as_ref().ok_or(Error::ControlServiceResponseInvalid)?;
    let mut peer_entries = Vec::with_capacity(body.peer_entries.len());
    for peer in &body.peer_entries {
        peer_entries.push(PeerEntry {
            hop_field: hop_field_from_proto(peer.hop_field.as_ref())?,
            peer: Ia(peer.peer_isd_as),
            peer_interface: peer.peer_interface as u16,
            peer_mtu: peer.peer_mtu as u16,
        });
    }

    let static_info = body.extensions.and_then(|e| e.static_info).map(static_info_from_proto);

    Ok(AsEntry {
        local: Ia(body.isd_as),
        next: Ia(body.next_isd_as),
        hop_entry: HopEntry {
            hop_field: hop_field_from_proto(hop_entry.hop_field.as_ref())?,
            ingress_mtu: hop_entry.ingress_mtu as u16,
        },
        peer_entries,
        mtu: body.mtu as u16,
        extensions: PathSegmentExtensions { static_info },
    })
}

/// Returns the verified chain of an AS with a subject key ID, from the cache or else from the control service, after
/// updating the TRCs of the network to the one that the key ID refers to.
fn get_chain<'a>(
    network: &Network, cache: &'a mut Vec<CertChain>, key_id: &proto::VerificationKeyId, now: i64,
) -> Result<&'a CertChain> {
    if let Some(i) = cache
        .iter()
        .position(|c| c.ia.0 == key_id.isd_as && c.as_cert.subject_key_id() == key_id.subject_key_id.as_slice())
    {
        return Ok(&cache[i]);
    }

    // The signer refers to the latest TRC that it had, which the network may not have yet. If the network cannot
    // update its TRCs, the chain may still be verified against the TRCs that it has.
    let _ = network.update_trcs(Ia(key_id.isd_as).isd(), key_id.trc_base, key_id.trc_serial, now);

    let chain = network.fetch_chain(Ia(key_id.isd_as), &key_id.subject_key_id, now)?;
    cache.push(chain);
    Ok(cache.last().unwrap())
}

/// Verifies the signature of an AS entry over the parts of its signature input: its header and body, and the
/// associated data in the remaining parts.
fn verify_as_entry(
    network: &Network, cache: &mut Vec<CertChain>, signed: &proto::SignedMessage, parts: &[&[u8]], now: i64,
) -> Result<()> {
    let associated_data_len: usize = parts[1..].iter().map(|p| p.len()).sum();
    let invalid = |_| Error::SignatureInvalid;

    let header_and_body =
        proto::HeaderAndBodyInternal::decode(signed.header_and_body.as_slice()).map_err(invalid)?;
    let header = proto::Header::decode(header_and_body.header.as_slice()).map_err(invalid)?;
    let body = proto::AsEntrySignedBody::decode(header_and_body.body.as_slice()).map_err(invalid)?;
    let key_id = proto::VerificationKeyId::decode(header.verification_key_id.as_slice()).map_err(invalid)?;

    // The AS that created the entry signed it, with the associated data that the header announces
    if key_id.isd_as != body.isd_as
        || header.associated_data_length < 0
        || header.associated_data_length as usize != associated_data_len
    {
        return Err(Error::SignatureInvalid);
    }

    let chain = get_chain(network, cache, &key_id, now)?;
    chain.verify_signature(header.signature_algorithm, parts, &signed.signature)
}

/// Verifies the signatures of the AS entries of a segment. The signature input of an AS entry is its header and body,
/// followed by the segment information and the header, body and signature of each AS entry before it.
fn verify_segment(network: &Network, cache: &mut Vec<CertChain>, segment: &proto::PathSegment, now: i64) -> Result<()> {
    if segment.as_entries.is_empty() {
        return Err(Error::SignatureInvalid);
    }
    let mut parts: Vec<&[u8]> = vec![&[], &segment.segment_info];
    for entry in &segment.as_entries {
        let signed = entry.signed.as_ref().ok_or(Error::SignatureInvalid)?;
        parts[0] = &signed.header_and_body;
        verify_as_entry(network, cache, signed, &parts, now)?;
        parts.push(&signed.header_and_body);
        parts.push(&signed.signature);
    }
    Ok(())
}

/// Converts the segments of a response of the control service. Like csnet, only the first group of segments of the
/// response (all of one segment type) is converted. Returns the type of the segments and the segments.
///
/// If a network with TRCs is given, the segments whose signatures cannot be verified against them are left out.
fn segments_from_proto(
    response: &proto::SegmentsResponse, network: Option<&Network>,
) -> Result<(SegmentType, Vec<PathSegment>)> {
    let Some(entry) = response.segments.first() else {
        return Ok((SegmentType::Unspecified, Vec::new()));
    };
    let segment_type = match entry.key {
        1 => SegmentType::Up,
        2 => SegmentType::Down,
        3 => SegmentType::Core,
        _ => SegmentType::Unspecified,
    };
    let group = entry.value.clone().unwrap_or_default();

    // Without TRCs, the segments cannot be verified, see Network::load_trcs()
    let verifier = network.filter(|n| n.has_trcs());
    static WARNED: AtomicBool = AtomicBool::new(false);
    if network.is_some() && verifier.is_none() && !WARNED.swap(true, Ordering::Relaxed) {
        eprintln!("WARNING: the path segments are not verified, as the network has no TRCs");
    }
    let now = network_trcs::now();
    let mut cache = Vec::new();

    let mut segments = Vec::with_capacity(group.segments.len());
    for pb_seg in &group.segments {
        if let Some(network) = verifier {
            match verify_segment(network, &mut cache, pb_seg, now) {
                Err(Error::MemAllocFail) => return Err(Error::MemAllocFail),
                Err(e) => {
                    eprintln!("Ignoring a path segment that cannot be verified ({}, code {})", e.message(), e.code());
                    continue;
                }
                Ok(()) => {}
            }
        }

        let info = proto::SegmentInformation::decode(pb_seg.segment_info.as_slice())
            .map_err(|_| Error::ControlServiceResponseInvalid)?;
        let as_entries = pb_seg.as_entries.iter().map(as_entry_from_proto).collect::<Result<Vec<_>>>()?;
        segments.push(PathSegment {
            info: SegmentInfo {
                timestamp: info.timestamp,
                // In the Go proto definition the segment ID is uint32. However, in the SCION dataplane
                // specification the segment ID is only 16-bit wide, hence it is cast down.
                segment_id: info.segment_id as u16,
            },
            as_entries,
        });
    }
    Ok((segment_type, segments))
}

/// The error for a gRPC status code that is not 0. The status code is `None` if the control service did not send one.
fn grpc_status_to_error(status: Option<i32>) -> Error {
    match status {
        None => Error::ControlServiceRequestFail,
        Some(_) => Error::ControlServiceError,
    }
}

fn request(cs_addr: SocketAddr, src: Ia, dst: Ia) -> Result<grpc::Response> {
    let req = proto::SegmentsRequest { src_isd_as: src.0, dst_isd_as: dst.0 };
    grpc::unary_call(cs_addr, SEGMENTS_PATH, &req.encode_to_vec())
}

#[cfg(test)]
fn lookup_at(cs_addr: SocketAddr, src: Ia, dst: Ia) -> Result<Vec<PathSegment>> {
    lookup_verified(cs_addr, src, dst, None)
}

fn lookup_verified(cs_addr: SocketAddr, src: Ia, dst: Ia, network: Option<&Network>) -> Result<Vec<PathSegment>> {
    let response = request(cs_addr, src, dst)?;
    if response.status != Some(0) {
        return Err(grpc_status_to_error(response.status));
    }
    let response = proto::SegmentsResponse::decode(response.message.as_slice())
        .map_err(|_| Error::ControlServiceResponseInvalid)?;
    Ok(segments_from_proto(&response, network)?.1)
}

/// Looks up the path segments required to build a path between a given source AS and destination AS by making the
/// required gRPC call to the control service of the local AS. If the network has TRCs, the segments that cannot be
/// verified against them are left out.
pub fn path_segments_lookup(network: &Network, src: Ia, dst: Ia) -> Result<Vec<PathSegment>> {
    lookup_verified(network.topology.cs_addr, src, dst, Some(network))
}

fn dst_core_check_at(cs_addr: SocketAddr, src: Ia, dst: Ia) -> Result<bool> {
    let single_isd = src.isd() == dst.isd();
    let response = request(cs_addr, src.to_wildcard(), dst)?;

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

/// Determines whether the destination AS is a core AS by making a segment lookup.
///
/// 1. `src` and `dst` are in different ISDs: if a direct lookup `wildcard(src)->dst` succeeds, then `dst` is a core
///    AS, else it is not.
/// 2. `src` and `dst` are in the same ISD: a direct lookup `wildcard(src)->dst` should always succeed. If the type of
///    the segments is core, `dst` is a core AS, otherwise it is not. If there are no segments, `dst` is a core AS.
pub fn dst_core_check(topology: &Topology, src: Ia, dst: Ia) -> Result<bool> {
    dst_core_check_at(topology.cs_addr, src, dst)
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
    use std::sync::{Arc, Mutex};
    use std::thread;

    use super::*;

    fn ia(s: &str) -> Ia {
        Ia::parse(s).unwrap()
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
        let dst = ia("1-ff00:0:112");
        assert_eq!(lookup_at(addr, src, dst).unwrap_err(), expected);
        assert_eq!(dst_core_check_at(addr, src, dst).unwrap_err(), expected);
    }

    #[test]
    fn requests_control_service_not_reachable() {
        // Nothing listens on the port after the listening socket is closed.
        let (listener, addr) = loopback_listener();
        drop(listener);
        assert_requests_fail(addr, Error::ControlServiceConnectFail);
    }

    // Answers two connections with the reply (if any) and closes them.
    fn start_plain_control_service(listener: TcpListener, reply: Option<&'static [u8]>) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut stream, _)) = listener.accept() {
                    if let Some(reply) = reply {
                        let _ = stream.write_all(reply);
                    }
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
        requests: Arc<Mutex<Vec<proto::SegmentsRequest>>>,
        handle: thread::JoinHandle<()>,
    }

    fn start_grpc_control_service(reply: GrpcReply, connections: usize) -> TestService {
        let (listener, addr) = loopback_listener();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let captured = requests.clone();
        let handle = thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                for _ in 0..connections {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut conn = h2::server::handshake(socket).await.unwrap();
                    while let Some(Ok((request, mut respond))) = conn.accept().await {
                        let mut body = request.into_body();
                        let mut data = Vec::new();
                        while let Some(chunk) = body.data().await {
                            let chunk = chunk.unwrap();
                            let _ = body.flow_control().release_capacity(chunk.len());
                            data.extend_from_slice(&chunk);
                        }
                        captured.lock().unwrap().push(proto::SegmentsRequest::decode(&data[5..]).unwrap());

                        let response = http::Response::builder()
                            .status(200)
                            .header("content-type", "application/grpc")
                            .body(())
                            .unwrap();
                        let mut stream = respond.send_response(response, false).unwrap();
                        let mut framed = vec![0u8];
                        framed.extend_from_slice(&(reply.message.len() as u32).to_be_bytes());
                        framed.extend_from_slice(&reply.message);
                        stream.send_data(bytes::Bytes::from(framed), false).unwrap();
                        let mut trailers = http::HeaderMap::new();
                        if let Some(status) = reply.status {
                            trailers.insert("grpc-status", status.to_string().parse().unwrap());
                        }
                        stream.send_trailers(trailers).unwrap();
                    }
                }
            });
        });
        TestService { addr, requests, handle }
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
        let service = start_grpc_control_service(
            GrpcReply { status: Some(0), message: pb_response(1, 2).encode_to_vec() },
            1,
        );
        let src = ia("1-ff00:0:111");
        let dst = ia("1-ff00:0:110");
        let segments = lookup_at(service.addr, src, dst).unwrap();
        service.handle.join().unwrap();

        let requests = service.requests.lock().unwrap();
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
        let service =
            start_grpc_control_service(GrpcReply { status: Some(0), message: Vec::new() }, 1);
        let segments = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap();
        service.handle.join().unwrap();
        assert!(segments.is_empty());
    }

    #[test]
    fn lookup_grpc_error_status() {
        let service = start_grpc_control_service(GrpcReply { status: Some(2), message: Vec::new() }, 1);
        let err = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap_err();
        service.handle.join().unwrap();
        assert_eq!(err, Error::ControlServiceError);
    }

    #[test]
    fn lookup_without_grpc_status() {
        let service = start_grpc_control_service(GrpcReply { status: None, message: Vec::new() }, 1);
        let err = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap_err();
        service.handle.join().unwrap();
        assert_eq!(err, Error::ControlServiceRequestFail);
    }

    #[test]
    fn lookup_invalid_response() {
        let service =
            start_grpc_control_service(GrpcReply { status: Some(0), message: vec![0xff, 0xff, 0xff] }, 1);
        let err = lookup_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap_err();
        service.handle.join().unwrap();
        assert_eq!(err, Error::ControlServiceResponseInvalid);
    }

    #[test]
    fn dst_core_check_same_isd() {
        for (key, expected) in [(3, true), (1, false), (2, false)] {
            let service = start_grpc_control_service(
                GrpcReply { status: Some(0), message: pb_response(key, 1).encode_to_vec() },
                1,
            );
            let core = dst_core_check_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap();
            service.handle.join().unwrap();
            assert_eq!(core, expected);
            // The lookup is done from the wildcard of the source.
            assert_eq!(service.requests.lock().unwrap()[0].src_isd_as, ia("1-ff00:0:111").to_wildcard().0);
        }
    }

    #[test]
    fn dst_core_check_same_isd_no_segments_is_core() {
        let service = start_grpc_control_service(GrpcReply { status: Some(0), message: Vec::new() }, 1);
        let core = dst_core_check_at(service.addr, ia("1-ff00:0:111"), ia("1-ff00:0:110")).unwrap();
        service.handle.join().unwrap();
        assert!(core);
    }

    #[test]
    fn dst_core_check_different_isd() {
        for (status, expected) in [(0, Ok(true)), (2, Ok(false)), (5, Err(Error::ControlServiceError))] {
            let service = start_grpc_control_service(GrpcReply { status: Some(status), message: Vec::new() }, 1);
            let result = dst_core_check_at(service.addr, ia("1-ff00:0:111"), ia("2-ff00:0:210"));
            service.handle.join().unwrap();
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
}
