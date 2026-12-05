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

//! Path segments: the conversion of the path segments of a response of the control plane, which are verified against
//! the TRCs of the network.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use prost::Message;

use crate::common::as_entry::{
    AsEntry, BandwidthInfo, HopEntry, LatencyInfo, PathSegmentExtensions, PeerEntry, StaticInfoExtension,
};
use crate::common::hop_field::{HopField, MAC_LEN};
use crate::common::path_segment::{PathSegment, SegmentInfo, SegmentType};
use crate::control_plane::network::Network;
use crate::control_plane::network_trcs;
use crate::control_plane::path_metadata::{GeoCoordinates, LinkType};
use crate::control_plane::pki::cert_chain::CertChain;
use crate::control_plane::proto;
use crate::error::{Error, Result};
use crate::ia::Ia;

/// The path segments of one type that the control plane returned.
#[derive(Clone, Debug, PartialEq)]
pub struct SegmentList {
    /// The type of the segments, [`SegmentType::Unspecified`] if the control plane did not tell it.
    pub segment_type: SegmentType,
    pub segments: Vec<PathSegment>,
}

impl SegmentList {
    /// An empty list of segments of a type.
    pub fn empty(segment_type: SegmentType) -> SegmentList {
        SegmentList { segment_type, segments: Vec::new() }
    }
}

/// Converts a hop field, and fails if it is missing or its MAC does not have the length of a MAC.
fn hop_field_from_proto(pb: Option<&proto::HopField>) -> Result<HopField> {
    let pb = pb.ok_or(Error::ControlServiceResponseInvalid)?;
    let mac: [u8; MAC_LEN] = pb.mac.as_slice().try_into().map_err(|_| Error::ControlServiceResponseInvalid)?;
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
    if body.peer_entries.len() > usize::from(u16::MAX) {
        return Err(Error::ControlServiceResponseInvalid);
    }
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

/// Converts a path segment. Returns [`Error::ControlServiceResponseInvalid`] if the segment is malformed.
fn segment_from_proto(pb_seg: &proto::PathSegment) -> Result<PathSegment> {
    let info = proto::SegmentInformation::decode(pb_seg.segment_info.as_slice())
        .map_err(|_| Error::ControlServiceResponseInvalid)?;
    let as_entries = pb_seg.as_entries.iter().map(as_entry_from_proto).collect::<Result<Vec<_>>>()?;
    Ok(PathSegment {
        info: SegmentInfo {
            timestamp: info.timestamp,
            // In the Go proto definition the segment ID is uint32. However, in the SCION dataplane specification the
            // segment ID is only 16-bit wide, hence it is cast down.
            segment_id: info.segment_id as u16,
        },
        as_entries,
    })
}

/// Converts the path segments of a response of the control plane. If the network has TRCs, the segments that cannot
/// be verified against them are left out, and so are the malformed segments, which a network without TRCs does not
/// verify.
pub fn segments_from_proto(network: &Network, pb_segments: &[proto::PathSegment]) -> Result<Vec<PathSegment>> {
    // Without TRCs, the segments cannot be verified, see Network::load_trcs()
    let verify = network.has_trcs();
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !verify && !WARNED.swap(true, Ordering::Relaxed) {
        eprintln!("WARNING: the path segments are not verified, as the network has no TRCs");
    }
    let now = network_trcs::now();
    let mut cache = Vec::new();

    let mut segments = Vec::with_capacity(pb_segments.len());
    for pb_seg in pb_segments {
        if verify {
            match verify_segment(network, &mut cache, pb_seg, now) {
                Err(Error::MemAllocFail) => return Err(Error::MemAllocFail),
                Err(e) => {
                    eprintln!("Ignoring a path segment that cannot be verified ({}, code {})", e.message(), e.code());
                    continue;
                }
                Ok(()) => {}
            }
        }

        // A malformed segment, which a network without TRCs does not verify, is left out
        match segment_from_proto(pb_seg) {
            Err(Error::MemAllocFail) => return Err(Error::MemAllocFail),
            Err(_) => {}
            Ok(segment) => segments.push(segment),
        }
    }
    Ok(segments)
}
