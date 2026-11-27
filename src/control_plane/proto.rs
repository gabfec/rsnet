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

//! The protobuf messages of the control service that the library uses.
//!
//! They are written by hand with prost, the field numbers match the `.proto` files in `proto/`. Maps of the
//! protobuf definitions are declared as repeated entries, which has the same wire format, because the order of
//! the entries of `SegmentsResponse.segments` matters (csnet only uses the first one).

use std::collections::HashMap;

/// `proto.control_plane.v1.SegmentsRequest`
#[derive(Clone, PartialEq, prost::Message)]
pub struct SegmentsRequest {
    #[prost(uint64, tag = "1")]
    pub src_isd_as: u64,
    #[prost(uint64, tag = "2")]
    pub dst_isd_as: u64,
}

/// `proto.control_plane.v1.SegmentsResponse.Segments`
#[derive(Clone, PartialEq, prost::Message)]
pub struct Segments {
    #[prost(message, repeated, tag = "1")]
    pub segments: Vec<PathSegment>,
}

/// An entry of the map `SegmentsResponse.segments` (`map<int32, Segments>`).
#[derive(Clone, PartialEq, prost::Message)]
pub struct SegmentsEntry {
    #[prost(int32, tag = "1")]
    pub key: i32,
    #[prost(message, optional, tag = "2")]
    pub value: Option<Segments>,
}

/// `proto.control_plane.v1.SegmentsResponse`
#[derive(Clone, PartialEq, prost::Message)]
pub struct SegmentsResponse {
    #[prost(message, repeated, tag = "1")]
    pub segments: Vec<SegmentsEntry>,
}

/// `proto.control_plane.v1.PathSegment`
#[derive(Clone, PartialEq, prost::Message)]
pub struct PathSegment {
    #[prost(bytes = "vec", tag = "1")]
    pub segment_info: Vec<u8>,
    #[prost(message, repeated, tag = "2")]
    pub as_entries: Vec<AsEntry>,
}

/// `proto.control_plane.v1.SegmentInformation`
#[derive(Clone, PartialEq, prost::Message)]
pub struct SegmentInformation {
    #[prost(int64, tag = "1")]
    pub timestamp: i64,
    #[prost(uint32, tag = "2")]
    pub segment_id: u32,
}

/// `proto.control_plane.v1.ASEntry` (the unsigned extensions are not used)
#[derive(Clone, PartialEq, prost::Message)]
pub struct AsEntry {
    #[prost(message, optional, tag = "1")]
    pub signed: Option<SignedMessage>,
}

/// `proto.crypto.v1.SignedMessage`
#[derive(Clone, PartialEq, prost::Message)]
pub struct SignedMessage {
    #[prost(bytes = "vec", tag = "1")]
    pub header_and_body: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub signature: Vec<u8>,
}

/// `proto.crypto.v1.HeaderAndBodyInternal`
#[derive(Clone, PartialEq, prost::Message)]
pub struct HeaderAndBodyInternal {
    #[prost(bytes = "vec", tag = "1")]
    pub header: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub body: Vec<u8>,
}

/// `proto.control_plane.v1.ASEntrySignedBody`
#[derive(Clone, PartialEq, prost::Message)]
pub struct AsEntrySignedBody {
    #[prost(uint64, tag = "1")]
    pub isd_as: u64,
    #[prost(uint64, tag = "2")]
    pub next_isd_as: u64,
    #[prost(message, optional, tag = "3")]
    pub hop_entry: Option<HopEntry>,
    #[prost(message, repeated, tag = "4")]
    pub peer_entries: Vec<PeerEntry>,
    #[prost(uint32, tag = "5")]
    pub mtu: u32,
    #[prost(message, optional, tag = "6")]
    pub extensions: Option<PathSegmentExtensions>,
}

/// `proto.control_plane.v1.HopEntry`
#[derive(Clone, PartialEq, prost::Message)]
pub struct HopEntry {
    #[prost(message, optional, tag = "1")]
    pub hop_field: Option<HopField>,
    #[prost(uint32, tag = "2")]
    pub ingress_mtu: u32,
}

/// `proto.control_plane.v1.PeerEntry`
#[derive(Clone, PartialEq, prost::Message)]
pub struct PeerEntry {
    #[prost(uint64, tag = "1")]
    pub peer_isd_as: u64,
    #[prost(uint64, tag = "2")]
    pub peer_interface: u64,
    #[prost(uint32, tag = "3")]
    pub peer_mtu: u32,
    #[prost(message, optional, tag = "4")]
    pub hop_field: Option<HopField>,
}

/// `proto.control_plane.v1.HopField`
#[derive(Clone, PartialEq, prost::Message)]
pub struct HopField {
    #[prost(uint64, tag = "1")]
    pub ingress: u64,
    #[prost(uint64, tag = "2")]
    pub egress: u64,
    #[prost(uint32, tag = "3")]
    pub exp_time: u32,
    #[prost(bytes = "vec", tag = "4")]
    pub mac: Vec<u8>,
}

/// `proto.control_plane.v1.PathSegmentExtensions` (hidden path and digests are not used)
#[derive(Clone, PartialEq, prost::Message)]
pub struct PathSegmentExtensions {
    #[prost(message, optional, tag = "1")]
    pub static_info: Option<StaticInfoExtension>,
}

/// `proto.control_plane.v1.StaticInfoExtension`
#[derive(Clone, PartialEq, prost::Message)]
pub struct StaticInfoExtension {
    #[prost(message, optional, tag = "1")]
    pub latency: Option<LatencyInfo>,
    #[prost(message, optional, tag = "2")]
    pub bandwidth: Option<BandwidthInfo>,
    #[prost(map = "uint64, message", tag = "3")]
    pub geo: HashMap<u64, GeoCoordinates>,
    #[prost(map = "uint64, int32", tag = "4")]
    pub link_type: HashMap<u64, i32>,
    #[prost(map = "uint64, uint32", tag = "5")]
    pub internal_hops: HashMap<u64, u32>,
    #[prost(string, tag = "6")]
    pub note: String,
}

/// `proto.control_plane.v1.LatencyInfo` (values in microseconds)
#[derive(Clone, PartialEq, prost::Message)]
pub struct LatencyInfo {
    #[prost(map = "uint64, uint32", tag = "1")]
    pub intra: HashMap<u64, u32>,
    #[prost(map = "uint64, uint32", tag = "2")]
    pub inter: HashMap<u64, u32>,
}

/// `proto.control_plane.v1.BandwidthInfo`
#[derive(Clone, PartialEq, prost::Message)]
pub struct BandwidthInfo {
    #[prost(map = "uint64, uint64", tag = "1")]
    pub intra: HashMap<u64, u64>,
    #[prost(map = "uint64, uint64", tag = "2")]
    pub inter: HashMap<u64, u64>,
}

/// `proto.control_plane.v1.GeoCoordinates`
#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoCoordinates {
    #[prost(float, tag = "1")]
    pub latitude: f32,
    #[prost(float, tag = "2")]
    pub longitude: f32,
    #[prost(string, tag = "3")]
    pub address: String,
}

/// `proto.crypto.v1.Header`
#[derive(Clone, PartialEq, prost::Message)]
pub struct Header {
    #[prost(int32, tag = "1")]
    pub signature_algorithm: i32,
    #[prost(bytes = "vec", tag = "2")]
    pub verification_key_id: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub timestamp: Option<Timestamp>,
    #[prost(bytes = "vec", tag = "4")]
    pub metadata: Vec<u8>,
    #[prost(int32, tag = "5")]
    pub associated_data_length: i32,
}

/// `google.protobuf.Timestamp`
#[derive(Clone, PartialEq, prost::Message)]
pub struct Timestamp {
    #[prost(int64, tag = "1")]
    pub seconds: i64,
    #[prost(int32, tag = "2")]
    pub nanos: i32,
}

/// `proto.control_plane.v1.VerificationKeyID`
#[derive(Clone, PartialEq, prost::Message)]
pub struct VerificationKeyId {
    #[prost(uint64, tag = "1")]
    pub isd_as: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub subject_key_id: Vec<u8>,
    #[prost(uint64, tag = "3")]
    pub trc_base: u64,
    #[prost(uint64, tag = "4")]
    pub trc_serial: u64,
}

/// `proto.control_plane.v1.ChainsRequest`
#[derive(Clone, PartialEq, prost::Message)]
pub struct ChainsRequest {
    #[prost(uint64, tag = "1")]
    pub isd_as: u64,
    #[prost(bytes = "vec", tag = "2")]
    pub subject_key_id: Vec<u8>,
    #[prost(message, optional, tag = "3")]
    pub date: Option<Timestamp>,
}

/// `proto.control_plane.v1.ChainsResponse`
#[derive(Clone, PartialEq, prost::Message)]
pub struct ChainsResponse {
    #[prost(message, repeated, tag = "1")]
    pub chains: Vec<Chain>,
}

/// `proto.control_plane.v1.Chain`
#[derive(Clone, PartialEq, prost::Message)]
pub struct Chain {
    #[prost(bytes = "vec", tag = "1")]
    pub as_cert: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub ca_cert: Vec<u8>,
}

/// `proto.control_plane.v1.TRCRequest`
#[derive(Clone, PartialEq, prost::Message)]
pub struct TrcRequest {
    #[prost(uint32, tag = "1")]
    pub isd: u32,
    #[prost(uint64, tag = "2")]
    pub base_number: u64,
    #[prost(uint64, tag = "3")]
    pub serial: u64,
}

/// `proto.control_plane.v1.TRCResponse`
#[derive(Clone, PartialEq, prost::Message)]
pub struct TrcResponse {
    #[prost(bytes = "vec", tag = "1")]
    pub trc: Vec<u8>,
}
