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

//! SCION paths: the path header encoding, path reversal and the path type used throughout the library.

use std::net::SocketAddr;

use crate::common::hop_field::{HOP_LEN, HopField};
use crate::common::info_field::{INFO_LEN, InfoField};
use crate::control_plane::path_metadata::PathMetadata;
use crate::error::{Error, Result};
use crate::ia::Ia;

pub const MAX_INFS: usize = 3;
pub const MAX_HOPS: usize = 64;
pub const META_LEN: usize = 4;
/// The length of the longest SCION path header.
pub const MAX_PATH_LEN: usize = META_LEN + MAX_INFS * INFO_LEN + MAX_HOPS * HOP_LEN;

/// The flags in the first byte of a hop field.
const HOP_FLAG_EGRESS_ROUTER_ALERT: u8 = 0x1;
const HOP_FLAG_INGRESS_ROUTER_ALERT: u8 = 0x2;
/// The flag in the first byte of an info field that is set if the segment is traversed in construction direction.
const INFO_FLAG_CONS_DIR: u8 = 0x1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PathType {
    Empty = 0,
    Scion = 1,
}

impl PathType {
    pub fn from_u8(v: u8) -> Option<PathType> {
        match v {
            0 => Some(PathType::Empty),
            1 => Some(PathType::Scion),
            _ => None,
        }
    }
}

/// A cache the C API uses to hold C views of the path (for example the C layout of the metadata). It is not cloned.
#[derive(Default)]
pub(crate) struct FfiCache(pub(crate) std::cell::OnceCell<Box<dyn std::any::Any + Send>>);

impl Clone for FfiCache {
    fn clone(&self) -> FfiCache {
        FfiCache::default()
    }
}

impl std::fmt::Debug for FfiCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FfiCache")
    }
}

/// A SCION path.
#[derive(Clone, Debug)]
pub struct Path {
    pub src: Ia,
    pub dst: Ia,
    /// The address of the border router the packets are sent to. `None` for an empty path and for paths that were
    /// deserialized from a packet before the underlay of the packet is set.
    pub underlay_next_hop: Option<SocketAddr>,
    pub path_type: PathType,
    /// The raw SCION path header (empty for an empty path).
    pub raw: Vec<u8>,
    pub metadata: Option<PathMetadata>,
    pub weight: u32,
    /// The monotonic time in nanoseconds at which an SCMP error reported the path as down, 0 if it was not.
    pub down_since: u64,
    /// Holds the C view of the metadata for the C API (`scion_path_get_metadata`).
    pub(crate) ffi_cache: FfiCache,
}

impl Path {
    /// Creates a path without metadata and without an underlay.
    pub fn new(src: Ia, dst: Ia, path_type: PathType, raw: Vec<u8>) -> Path {
        Path {
            src,
            dst,
            underlay_next_hop: None,
            path_type,
            raw,
            metadata: None,
            weight: 0,
            down_since: 0,
            ffi_cache: FfiCache::default(),
        }
    }

    /// Creates the path between two hosts in the same AS.
    pub fn empty(ia: Ia) -> Path {
        Path::new(ia, ia, PathType::Empty, Vec::new())
    }

    /// Creates an empty path in which a socket can store the path that a packet was received on. Its buffer fits the
    /// longest SCION path, so receiving a packet on the path does not allocate memory.
    pub fn for_receiving() -> Path {
        Path::new(Ia(0), Ia(0), PathType::Empty, Vec::with_capacity(MAX_PATH_LEN))
    }

    /// Replaces the content of the path with a raw header, for example the one of the path that a packet was received
    /// on. The raw header is copied into the buffer of the path, which is reused, so memory is only allocated if the
    /// buffer is too small. The metadata, the weight and the down time are reset.
    pub fn set_raw(&mut self, src: Ia, dst: Ia, path_type: PathType, raw: &[u8]) {
        if self.raw.capacity() < raw.len() {
            // The buffer fits the longest SCION path, so a path that packets are received on is not grown again
            self.raw.reserve_exact(raw.len().max(MAX_PATH_LEN) - self.raw.len());
        }
        self.raw.clear();
        self.raw.extend_from_slice(raw);
        self.src = src;
        self.dst = dst;
        self.path_type = path_type;
        self.underlay_next_hop = None;
        self.metadata = None;
        self.weight = 0;
        self.down_since = 0;
        self.ffi_cache = FfiCache::default();
    }

    /// The length of the path header in bytes.
    pub fn header_len(&self) -> usize {
        match self.path_type {
            PathType::Empty => 0,
            PathType::Scion => self.raw.len(),
        }
    }

    /// Reverses the path, which is needed to answer a packet.
    pub fn reverse(&mut self) -> Result<()> {
        std::mem::swap(&mut self.src, &mut self.dst);
        match self.path_type {
            PathType::Empty => Ok(()),
            PathType::Scion => {
                raw_reverse(&mut self.raw)?;
                self.metadata = None;
                self.ffi_cache = FfiCache::default();
                Ok(())
            }
        }
    }

    /// The number of ASes on the path (0 for an empty path).
    pub fn num_hops(&self) -> usize {
        match (self.path_type, &self.metadata) {
            (PathType::Empty, _) | (_, None) => 0,
            (_, Some(meta)) => meta.interfaces.len() / 2 + 1,
        }
    }

    /// Whether an SCMP error reported the path as down.
    pub fn is_down(&self) -> bool {
        self.down_since != 0
    }

    /// Two paths are the same if they use the same interfaces, whatever their expiry times and MAC fields are.
    pub fn is_same(&self, other: &Path) -> bool {
        match (&self.metadata, &other.metadata) {
            (Some(a), Some(b)) => a.interfaces == b.interfaces,
            (None, None) => self.path_type == other.path_type,
            _ => false,
        }
    }

    /// Sets the router alert flag of the hop field of the router of the interface with the given index on the path.
    /// The interfaces are counted in the order the packet travels. All other router alert flags are cleared. The raw
    /// path is changed in place.
    pub fn set_router_alert(&mut self, interface_index: usize) -> Result<()> {
        if self.path_type != PathType::Scion {
            return Err(Error::PathTypeInvalid);
        }
        raw_set_router_alert(&mut self.raw, interface_index)
    }
}

/// Formats the hops and the MTU of a path like `scion_path_print`, for example
/// `Hops: [1-ff00:0:110 1>2 1-ff00:0:111 3>4 1-ff00:0:112] MTU: 1400`. A path that was received in a packet has no
/// metadata, so its hops are unknown.
impl std::fmt::Display for Path {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let meta = match (self.path_type, &self.metadata) {
            (PathType::Empty, _) => return f.write_str("Hops: Empty Path"),
            (PathType::Scion, None) => return f.write_str("Hops: unknown (no metadata)"),
            (PathType::Scion, Some(meta)) => meta,
        };
        f.write_str("Hops: [")?;
        let interfaces = &meta.interfaces;
        if let (Some(first), Some(last)) = (interfaces.first(), interfaces.last()) {
            write!(f, "{} {}>", first.ia, first.id)?;
            // The intermediate ASes, each with the interface the path enters and the one it leaves the AS at
            for i in 0..interfaces.len().saturating_sub(2) / 2 {
                let (entry, exit) = (&interfaces[2 * i + 1], &interfaces[2 * i + 2]);
                write!(f, "{} {} {}>", entry.id, entry.ia, exit.id)?;
            }
            write!(f, "{} {}", last.id, last.ia)?;
        }
        write!(f, "] MTU: {}", meta.mtu)
    }
}

/// The meta header of a SCION path.
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// | C |  CurrHF   |    RSV    |  Seg0Len  |  Seg1Len  |  Seg2Len  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MetaHdr {
    pub curr_inf: u8,
    pub curr_hf: u8,
    pub seg_len: [u8; 3],
}

impl MetaHdr {
    pub fn serialize(&self, buf: &mut [u8]) {
        let mut line = (u32::from(self.curr_inf) << 30) | (u32::from(self.curr_hf & 0x3f) << 24);
        line |= u32::from(self.seg_len[0] & 0x3f) << 12;
        line |= u32::from(self.seg_len[1] & 0x3f) << 6;
        line |= u32::from(self.seg_len[2] & 0x3f);
        buf[..4].copy_from_slice(&line.to_be_bytes());
    }

    pub fn deserialize(buf: &[u8]) -> MetaHdr {
        let line = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        MetaHdr {
            curr_inf: (line >> 30) as u8,
            curr_hf: ((line >> 24) & 0x3f) as u8,
            seg_len: [((line >> 12) & 0x3f) as u8, ((line >> 6) & 0x3f) as u8, (line & 0x3f) as u8],
        }
    }
}

/// A decoded SCION path header: the meta header, the info fields and the hop fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathHeader {
    pub meta: MetaHdr,
    pub info_fields: Vec<InfoField>,
    pub hop_fields: Vec<HopField>,
}

impl PathHeader {
    /// The number of bytes of the serialized header.
    pub fn serialized_len(&self) -> usize {
        META_LEN + self.info_fields.len() * INFO_LEN + self.hop_fields.len() * HOP_LEN
    }

    /// Serializes the header to a new buffer.
    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = vec![0u8; self.serialized_len()];
        self.serialize_into(&mut buf);
        buf
    }

    /// Serializes the header into `buf`, which must be at least `serialized_len()` bytes long.
    pub fn serialize_into(&self, buf: &mut [u8]) {
        self.meta.serialize(buf);
        let mut offset = META_LEN;
        for info in &self.info_fields {
            info.serialize(&mut buf[offset..]);
            offset += INFO_LEN;
        }
        for hop in &self.hop_fields {
            hop.serialize(&mut buf[offset..]);
            offset += HOP_LEN;
        }
    }

    /// Deserializes a header from a buffer. Bytes after the header are ignored.
    pub fn deserialize(buf: &[u8]) -> Result<PathHeader> {
        if buf.len() < META_LEN {
            return Err(Error::NotEnoughData);
        }
        let meta = MetaHdr::deserialize(buf);

        let mut num_inf = 0usize;
        let mut num_hf = 0usize;
        for i in (0..3).rev() {
            if meta.seg_len[i] == 0 && num_inf > 0 {
                return Err(Error::MetaHdrInvalid);
            }
            if meta.seg_len[i] > 0 && num_inf == 0 {
                num_inf = i + 1;
            }
            num_hf += usize::from(meta.seg_len[i]);
        }

        if buf.len() < META_LEN + num_inf * INFO_LEN + num_hf * HOP_LEN {
            return Err(Error::NotEnoughData);
        }
        if num_hf > MAX_HOPS {
            return Err(Error::MetaHdrInvalid);
        }

        let mut offset = META_LEN;
        let mut info_fields = Vec::with_capacity(num_inf);
        for _ in 0..num_inf {
            info_fields.push(InfoField::deserialize(&buf[offset..]));
            offset += INFO_LEN;
        }
        let mut hop_fields = Vec::with_capacity(num_hf);
        for _ in 0..num_hf {
            hop_fields.push(HopField::deserialize(&buf[offset..]));
            offset += HOP_LEN;
        }
        Ok(PathHeader { meta, info_fields, hop_fields })
    }

    /// Reverses the header in place, so that it describes the path from the destination back to the source.
    pub fn reverse(&mut self) {
        self.info_fields.reverse();
        match self.info_fields.len() {
            3 => self.meta.seg_len.swap(0, 2),
            2 => self.meta.seg_len.swap(0, 1),
            _ => {}
        }
        for info in &mut self.info_fields {
            info.cons_dir = !info.cons_dir;
        }
        self.hop_fields.reverse();

        // We don't simply reset to 0, as it might not be 0 if we are not the last hop in the path.
        self.meta.curr_inf = (self.info_fields.len() as u8).wrapping_sub(self.meta.curr_inf).wrapping_sub(1);
        self.meta.curr_hf = (self.hop_fields.len() as u8).wrapping_sub(self.meta.curr_hf).wrapping_sub(1);
    }
}

/// Reads the meta header of a raw path and counts its info and hop fields.
fn count_fields(raw: &[u8]) -> Result<(MetaHdr, usize, usize)> {
    if raw.len() < META_LEN {
        return Err(Error::NotEnoughData);
    }
    let meta = MetaHdr::deserialize(raw);
    let mut num_inf = 0usize;
    let mut num_hf = 0usize;
    for i in (0..3).rev() {
        if meta.seg_len[i] == 0 && num_inf > 0 {
            return Err(Error::MetaHdrInvalid);
        }
        if meta.seg_len[i] > 0 && num_inf == 0 {
            num_inf = i + 1;
        }
        num_hf += usize::from(meta.seg_len[i]);
    }
    if raw.len() < META_LEN + num_inf * INFO_LEN + num_hf * HOP_LEN {
        return Err(Error::NotEnoughData);
    }
    Ok((meta, num_inf, num_hf))
}

/// Reverses the order of the fields of the given length in a buffer, in place.
fn reverse_fields(fields: &mut [u8], len: usize) {
    let n = fields.len() / len;
    for i in 0..n / 2 {
        let (a, b) = fields.split_at_mut((n - 1 - i) * len);
        a[i * len..(i + 1) * len].swap_with_slice(&mut b[..len]);
    }
}

/// Reverses a raw path header in place, without allocating memory. An empty header (an empty path) is left as it is.
pub fn raw_reverse(raw: &mut [u8]) -> Result<()> {
    if raw.is_empty() {
        return Ok(());
    }
    let (mut meta, num_inf, num_hf) = count_fields(raw)?;

    let info_start = META_LEN;
    let hop_start = info_start + num_inf * INFO_LEN;

    // reverse cons dir flag
    for i in 0..num_inf {
        raw[info_start + i * INFO_LEN] ^= INFO_FLAG_CONS_DIR;
    }

    // reverse info fields
    reverse_fields(&mut raw[info_start..hop_start], INFO_LEN);
    match num_inf {
        3 => meta.seg_len.swap(0, 2),
        2 => meta.seg_len.swap(0, 1),
        _ => {}
    }

    // reverse hop fields
    reverse_fields(&mut raw[hop_start..hop_start + num_hf * HOP_LEN], HOP_LEN);

    // We don't simply reset to 0, as it might not be 0 if we are not the last hop in the path.
    meta.curr_inf = (num_inf as u8).wrapping_sub(meta.curr_inf).wrapping_sub(1);
    meta.curr_hf = (num_hf as u8).wrapping_sub(meta.curr_hf).wrapping_sub(1);
    meta.serialize(raw);
    Ok(())
}

/// Sets the router alert of the interface with the index on a raw path in place, see [`Path::set_router_alert`].
fn raw_set_router_alert(raw: &mut [u8], interface_index: usize) -> Result<()> {
    let (meta, num_inf, num_hf) = count_fields(raw)?;
    let hop_start = META_LEN + num_inf * INFO_LEN;
    let hop_at = |raw: &[u8], index: usize| HopField::deserialize(&raw[hop_start + index * HOP_LEN..]);

    let mut info_fields = [InfoField::default(); MAX_INFS];
    for (i, info) in info_fields.iter_mut().enumerate().take(num_inf) {
        *info = InfoField::deserialize(&raw[META_LEN + i * INFO_LEN..]);
    }

    // The hop fields are in the order the packet travels, also in a segment that is not traversed in its
    // construction direction. Count the interfaces in that order, like the path metadata does.
    let mut found: Option<(usize, u8)> = None;
    let mut index = 0usize;
    let mut first_hop = 0usize;
    for segment in 0..num_inf {
        if found.is_some() {
            break;
        }
        let info = info_fields[segment];
        let segment_len = usize::from(meta.seg_len[segment]);
        let has_next_segment = segment + 1 < num_inf;

        for i in 0..segment_len {
            if found.is_some() {
                break;
            }
            let hop = hop_at(raw, first_hop + i);
            let mut arrival_used = arrival_interface(&info, &hop) != 0;
            let mut departure_used = departure_interface(&info, &hop) != 0;

            if i == 0 && segment > 0 && is_shortcut(&info_fields[segment - 1], &hop_at(raw, first_hop - 1), &info, &hop)
            {
                arrival_used = false;
            }
            if i + 1 == segment_len
                && has_next_segment
                && is_shortcut(&info, &hop, &info_fields[segment + 1], &hop_at(raw, first_hop + segment_len))
            {
                departure_used = false;
            }

            // The ingress flag is for the router of the construction ingress interface, the egress flag for the
            // router of the construction egress interface.
            if arrival_used {
                if index == interface_index {
                    let alert =
                        if info.cons_dir { HOP_FLAG_INGRESS_ROUTER_ALERT } else { HOP_FLAG_EGRESS_ROUTER_ALERT };
                    found = Some((first_hop + i, alert));
                }
                index += 1;
            }
            if departure_used && found.is_none() {
                if index == interface_index {
                    let alert =
                        if info.cons_dir { HOP_FLAG_EGRESS_ROUTER_ALERT } else { HOP_FLAG_INGRESS_ROUTER_ALERT };
                    found = Some((first_hop + i, alert));
                }
                index += 1;
            }
        }
        first_hop += segment_len;
    }

    let (found_hop, found_alert) = found.ok_or(Error::IndexOutOfRange)?;

    // Only the hop field of the interface has an alert, the others lose theirs
    for i in 0..num_hf {
        raw[hop_start + i * HOP_LEN] &= !(HOP_FLAG_INGRESS_ROUTER_ALERT | HOP_FLAG_EGRESS_ROUTER_ALERT);
    }
    raw[hop_start + found_hop * HOP_LEN] |= found_alert;
    Ok(())
}

// The interface a packet enters the AS on, in the direction of travel. The interfaces of a hop field are named after
// the construction direction, so which one it is depends on the direction the segment is traversed in.
fn arrival_interface(info: &InfoField, hop: &HopField) -> u16 {
    if info.cons_dir { hop.cons_ingress } else { hop.cons_egress }
}

// The interface a packet leaves the AS on, in the direction of travel.
fn departure_interface(info: &InfoField, hop: &HopField) -> u16 {
    if info.cons_dir { hop.cons_egress } else { hop.cons_ingress }
}

// Determines whether two consecutive segments are joined at a shortcut, that is, whether the packet turns around in an
// AS without going through its core. The two hop fields of that AS then carry an interface towards the parent AS that
// is not used. Hop fields of a peering link are not affected.
fn is_shortcut(info: &InfoField, last_hop: &HopField, next_info: &InfoField, next_hop: &HopField) -> bool {
    !info.peer && departure_interface(info, last_hop) != 0 && arrival_interface(next_info, next_hop) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control_plane::path_metadata::{PathInterface, PathMetadata};

    // Path from AS 221 to AS 121 in the test topology
    const PATH_221_121: [u8; 100] = [
        0x00, 0x00, 0x20, 0x82, 0x00, 0x00, 0x36, 0x72, 0x67, 0x37, 0x5e, 0xfc, 0x00, 0x00, 0x6d, 0x1d, 0x67, 0x37,
        0x5e, 0xb3, 0x01, 0x00, 0xf9, 0x5f, 0x67, 0x37, 0x5e, 0xae, 0x00, 0x3f, 0x00, 0x02, 0x00, 0x00, 0x87, 0x2d,
        0x92, 0x63, 0xd1, 0x97, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xf4, 0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf, 0x00, 0x3f,
        0x01, 0xf6, 0x00, 0x00, 0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x03, 0xe1, 0x00,
        0x16, 0xdf, 0xd5, 0x4b, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x04, 0x25, 0x66, 0x37, 0x02, 0x8d, 0xda, 0x00, 0x3f,
        0x00, 0x03, 0x00, 0x00, 0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd,
    ];

    fn hop(ingress: u16, egress: u16, mac: [u8; 6]) -> HopField {
        HopField { exp_time: 63, cons_ingress: ingress, cons_egress: egress, mac, ..Default::default() }
    }

    fn info(cons_dir: bool, seg_id: u16, timestamp: u32) -> InfoField {
        InfoField { peer: false, cons_dir, seg_id, timestamp }
    }

    fn header_221_121() -> PathHeader {
        PathHeader {
            meta: MetaHdr { curr_inf: 0, curr_hf: 0, seg_len: [2, 2, 2] },
            info_fields: vec![
                info(false, 0x3672, 0x67375efc),
                info(false, 0x6d1d, 0x67375eb3),
                info(true, 0xf95f, 0x67375eae),
            ],
            hop_fields: vec![
                hop(2, 0, [0x87, 0x2d, 0x92, 0x63, 0xd1, 0x97]),
                hop(0, 500, [0xae, 0xe2, 0x32, 0xfe, 0xe4, 0xdf]),
                hop(502, 0, [0x31, 0x76, 0xc2, 0x99, 0x18, 0xf2]),
                hop(0, 3, [0xe1, 0x00, 0x16, 0xdf, 0xd5, 0x4b]),
                hop(0, 4, [0x25, 0x66, 0x37, 0x02, 0x8d, 0xda]),
                hop(3, 0, [0x2c, 0xad, 0xf3, 0x51, 0xb8, 0xbd]),
            ],
        }
    }

    #[test]
    fn init_raw_path() {
        let raw = header_221_121().serialize();
        assert_eq!(raw.len(), PATH_221_121.len());
        assert_eq!(raw, PATH_221_121);
    }

    #[test]
    fn reverse_path() {
        // Path from AS 222 to AS 133
        let mut raw: Vec<u8> = vec![
            0x8a, 0x00, 0x31, 0x04, 0x00, 0x00, 0xbc, 0xa0, 0x67, 0x3c, 0x94, 0x2c, 0x00, 0x00, 0x1d, 0x45, 0x67,
            0x3c, 0x94, 0x2a, 0x01, 0x00, 0xa8, 0x81, 0x67, 0x3c, 0x94, 0x24, 0x00, 0x3f, 0x01, 0x2d, 0x00, 0x00,
            0x52, 0xec, 0x27, 0xb3, 0x93, 0x97, 0x00, 0x3f, 0x00, 0x07, 0x00, 0x04, 0x1c, 0xe0, 0xb5, 0xd5, 0x20,
            0xe0, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xc3, 0xb4, 0xf1, 0xbd, 0xd5, 0xf7, 0xa7, 0x00, 0x3f, 0x01, 0xc2,
            0x00, 0x00, 0x27, 0xdb, 0xf5, 0xaa, 0xc9, 0x74, 0x00, 0x3f, 0x01, 0xf6, 0x01, 0xf7, 0x8b, 0xf1, 0x12,
            0x69, 0xa4, 0xd1, 0x00, 0x3f, 0x00, 0x01, 0x00, 0x03, 0xc9, 0x98, 0x08, 0x95, 0xd8, 0x17, 0x00, 0x3f,
            0x00, 0x00, 0x00, 0x69, 0x4c, 0x02, 0x3b, 0xd3, 0x7b, 0xc3, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x6f, 0x3d,
            0x29, 0x57, 0xdd, 0xce, 0x40, 0x00, 0x3f, 0x01, 0xdf, 0x01, 0xde, 0x90, 0x83, 0x9b, 0xd1, 0x33, 0x97,
            0x00, 0x3f, 0x00, 0x02, 0x00, 0x01, 0x02, 0x15, 0xf3, 0x9f, 0x69, 0x22, 0x00, 0x3f, 0x00, 0x02, 0x00,
            0x00, 0x7b, 0x26, 0x93, 0x71, 0x4f, 0x5b,
        ];
        // Path reversed by Go code, now from AS 133 to AS 222
        let expected: Vec<u8> = vec![
            0x00, 0x00, 0x41, 0x03, 0x00, 0x00, 0xa8, 0x81, 0x67, 0x3c, 0x94, 0x24, 0x01, 0x00, 0x1d, 0x45, 0x67,
            0x3c, 0x94, 0x2a, 0x01, 0x00, 0xbc, 0xa0, 0x67, 0x3c, 0x94, 0x2c, 0x00, 0x3f, 0x00, 0x02, 0x00, 0x00,
            0x7b, 0x26, 0x93, 0x71, 0x4f, 0x5b, 0x00, 0x3f, 0x00, 0x02, 0x00, 0x01, 0x02, 0x15, 0xf3, 0x9f, 0x69,
            0x22, 0x00, 0x3f, 0x01, 0xdf, 0x01, 0xde, 0x90, 0x83, 0x9b, 0xd1, 0x33, 0x97, 0x00, 0x3f, 0x00, 0x00,
            0x00, 0x6f, 0x3d, 0x29, 0x57, 0xdd, 0xce, 0x40, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x69, 0x4c, 0x02, 0x3b,
            0xd3, 0x7b, 0xc3, 0x00, 0x3f, 0x00, 0x01, 0x00, 0x03, 0xc9, 0x98, 0x08, 0x95, 0xd8, 0x17, 0x00, 0x3f,
            0x01, 0xf6, 0x01, 0xf7, 0x8b, 0xf1, 0x12, 0x69, 0xa4, 0xd1, 0x00, 0x3f, 0x01, 0xc2, 0x00, 0x00, 0x27,
            0xdb, 0xf5, 0xaa, 0xc9, 0x74, 0x00, 0x3f, 0x00, 0x00, 0x01, 0xc3, 0xb4, 0xf1, 0xbd, 0xd5, 0xf7, 0xa7,
            0x00, 0x3f, 0x00, 0x07, 0x00, 0x04, 0x1c, 0xe0, 0xb5, 0xd5, 0x20, 0xe0, 0x00, 0x3f, 0x01, 0x2d, 0x00,
            0x00, 0x52, 0xec, 0x27, 0xb3, 0x93, 0x97,
        ];
        raw_reverse(&mut raw).unwrap();
        assert_eq!(raw, expected);
    }

    #[test]
    fn serialize_meta_hdr() {
        let hdr = MetaHdr { curr_inf: 2, curr_hf: 7, seg_len: [3, 3, 4] };
        let mut buf = [0u8; 4];
        hdr.serialize(&mut buf);
        assert_eq!(buf, [0x87, 0x00, 0x30, 0xc4]);
    }

    #[test]
    fn deserialize_meta_hdr() {
        let hdr = MetaHdr::deserialize(&[0x87, 0x00, 0x30, 0xc4]);
        assert_eq!(hdr, MetaHdr { curr_inf: 2, curr_hf: 7, seg_len: [3, 3, 4] });
    }

    #[test]
    fn serialize_path() {
        let mut buf = [0u8; 100];
        header_221_121().serialize_into(&mut buf);
        assert_eq!(buf, PATH_221_121);
    }

    #[test]
    fn deserialize_path() {
        let mut buf = PATH_221_121;
        buf[0] = 0x85;
        buf[6] = 0x98;
        buf[7] = 0x90;
        buf[14] = 0x8c;
        buf[22] = 0xdc;
        buf[23] = 0x39;
        let h = PathHeader::deserialize(&buf).unwrap();
        assert_eq!(h.meta, MetaHdr { curr_inf: 2, curr_hf: 5, seg_len: [2, 2, 2] });
        assert_eq!(h.info_fields.len(), 3);
        assert_eq!(h.hop_fields.len(), 6);
        assert_eq!(h.info_fields[0], info(false, 0x9890, 0x67375efc));
        assert_eq!(h.info_fields[1], info(false, 0x8c1d, 0x67375eb3));
        assert_eq!(h.info_fields[2], info(true, 0xdc39, 0x67375eae));
        let expected = header_221_121();
        assert_eq!(h.hop_fields, expected.hop_fields);
    }

    // A raw path that is shorter than its meta header claims (e.g. one taken from a malformed packet) must be rejected
    // instead of being read past its end.
    fn assert_reverse_rejects_raw_path(hdr: MetaHdr, raw_length: usize) {
        let mut raw = vec![0u8; raw_length];
        if raw_length >= META_LEN {
            hdr.serialize(&mut raw);
        }
        let mut path = Path::new(Ia(0), Ia(0), PathType::Scion, raw);
        assert_eq!(path.reverse(), Err(Error::NotEnoughData));
    }

    #[test]
    fn reverse_path_shorter_than_meta_hdr() {
        assert_reverse_rejects_raw_path(MetaHdr::default(), META_LEN - 1);
    }

    #[test]
    fn reverse_path_missing_info_fields() {
        // One segment with two hop fields, but only the meta header is present.
        assert_reverse_rejects_raw_path(MetaHdr { seg_len: [2, 0, 0], ..Default::default() }, META_LEN);
    }

    #[test]
    fn reverse_path_missing_hop_fields() {
        // One segment with two hop fields, but the second hop field is cut short.
        assert_reverse_rejects_raw_path(
            MetaHdr { seg_len: [2, 0, 0], ..Default::default() },
            META_LEN + INFO_LEN + 2 * HOP_LEN - 1,
        );
    }

    #[test]
    fn meta_hdr_init() {
        assert_eq!(MetaHdr::default(), MetaHdr { curr_inf: 0, curr_hf: 0, seg_len: [0, 0, 0] });
    }

    #[test]
    fn meta_hdr_round_trip_extremes() {
        let hdr = MetaHdr { curr_inf: 3, curr_hf: 63, seg_len: [63, 63, 63] };
        let mut buf = [0u8; META_LEN];
        hdr.serialize(&mut buf);
        assert_eq!(MetaHdr::deserialize(&buf), hdr);
    }

    // A segment can only be empty if no segment follows it.
    #[test]
    fn deserialize_path_inconsistent_segment_lengths() {
        let mut buf = [0u8; META_LEN];
        MetaHdr { seg_len: [1, 0, 2], ..Default::default() }.serialize(&mut buf);
        assert_eq!(PathHeader::deserialize(&buf).unwrap_err(), Error::MetaHdrInvalid);
    }

    // A path has at most MAX_HOPS hop fields, although the segment lengths could announce more.
    #[test]
    fn deserialize_path_too_many_hops() {
        let mut buf = vec![0u8; META_LEN + 2 * INFO_LEN + 65 * HOP_LEN];
        MetaHdr { seg_len: [63, 2, 0], ..Default::default() }.serialize(&mut buf);
        assert_eq!(PathHeader::deserialize(&buf).unwrap_err(), Error::MetaHdrInvalid);
    }

    // A path that packets are received on keeps its buffer, also when an empty path is received in between.
    #[test]
    fn set_raw_reuses_the_buffer() {
        let mut path = Path::for_receiving();
        let buffer = path.raw.as_ptr();

        path.set_raw(Ia(1), Ia(2), PathType::Scion, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(path.raw.as_ptr(), buffer);

        path.set_raw(Ia(2), Ia(1), PathType::Empty, &[]);
        assert_eq!(path.path_type, PathType::Empty);
        assert!(path.raw.is_empty());

        path.set_raw(Ia(3), Ia(4), PathType::Scion, &[9, 10, 11, 12]);
        assert_eq!(path.raw.as_ptr(), buffer);
        assert_eq!(path.raw, [9, 10, 11, 12]);
        assert_eq!((path.src, path.dst), (Ia(3), Ia(4)));
        assert_eq!(path.path_type, PathType::Scion);
    }

    // Nothing of the previous path is kept, and the buffer grows for a path longer than any SCION path.
    #[test]
    fn set_raw_replaces_the_content() {
        let mut path = Path::for_receiving();
        path.metadata = Some(PathMetadata::default());
        path.weight = 7;
        path.down_since = 8;

        let raw = [0xabu8; 1000];
        path.set_raw(Ia(1), Ia(2), PathType::Scion, &raw);
        assert!(path.metadata.is_none());
        assert_eq!(path.weight, 0);
        assert_eq!(path.down_since, 0);
        assert_eq!(path.raw, raw);
    }

    #[test]
    fn path_get_numhops() {
        let empty = Path::empty(Ia(1));
        assert_eq!(empty.num_hops(), 0);

        let mut path = Path::new(Ia(1), Ia(2), PathType::Scion, Vec::new());
        path.metadata = Some(PathMetadata {
            interfaces: vec![PathInterface { id: 1, ia: Ia(1) }; 6],
            ..Default::default()
        });
        assert_eq!(path.num_hops(), 4);
    }

    #[test]
    fn reverse_empty_path() {
        let mut path = Path::new(Ia(1), Ia(2), PathType::Empty, Vec::new());
        path.reverse().unwrap();
        assert_eq!(path.src, Ia(2));
        assert_eq!(path.dst, Ia(1));
    }

    // PathType is an enum in Rust, so the C test_reverse_unknown_path_type cannot be expressed; unknown path types are
    // rejected when the packet is deserialized into a Path instead (see PathType::from_u8).
    #[test]
    fn path_type_from_u8() {
        assert_eq!(PathType::from_u8(0), Some(PathType::Empty));
        assert_eq!(PathType::from_u8(1), Some(PathType::Scion));
        assert_eq!(PathType::from_u8(5), None);
    }

    #[test]
    fn reverse_scion_path_swaps_and_drops_metadata() {
        let mut path = Path::new(Ia(1), Ia(2), PathType::Scion, PATH_221_121.to_vec());
        path.metadata = Some(PathMetadata::default());
        path.reverse().unwrap();
        assert_eq!((path.src, path.dst), (Ia(2), Ia(1)));
        assert!(path.metadata.is_none());
        path.reverse().unwrap();
        // curr_inf/curr_hf of the original are 0, reversing twice restores it
        assert_eq!(path.raw, PATH_221_121);
    }

    struct Segment {
        cons_dir: bool,
        peer: bool,
        hops: u8,
    }

    fn build_path(segments: &[Segment], hops: &[(u16, u16)]) -> Path {
        let mut meta = MetaHdr::default();
        let mut info_fields = Vec::new();
        for (i, s) in segments.iter().enumerate() {
            info_fields.push(InfoField { cons_dir: s.cons_dir, peer: s.peer, ..Default::default() });
            meta.seg_len[i] = s.hops;
        }
        let hop_fields = hops.iter().map(|&(i, e)| hop(i, e, [0; 6])).collect();
        let raw = PathHeader { meta, info_fields, hop_fields }.serialize();
        Path::new(Ia(0), Ia(0), PathType::Scion, raw)
    }

    // Asserts that exactly one router alert flag is set, in the given hop field.
    fn assert_router_alert(path: &Path, hops_len: usize, alert_hop: usize, alert_ingress: bool) {
        let h = PathHeader::deserialize(&path.raw).unwrap();
        assert_eq!(h.hop_fields.len(), hops_len);
        for (i, hf) in h.hop_fields.iter().enumerate() {
            assert_eq!(hf.ingress_router_alert, i == alert_hop && alert_ingress, "hop {i}");
            assert_eq!(hf.egress_router_alert, i == alert_hop && !alert_ingress, "hop {i}");
        }
    }

    // Sets the router alert for every interface of a path in turn and checks which hop field gets the flag.
    fn assert_router_alerts(segments: &[Segment], hops: &[(u16, u16)], expected: &[(usize, bool)]) {
        let mut path = build_path(segments, hops);
        // All flags are set on the same path, a flag set earlier must be cleared.
        for (i, &(hop, ingress)) in expected.iter().enumerate() {
            path.set_router_alert(i).unwrap();
            assert_router_alert(&path, hops.len(), hop, ingress);
        }
        // An unknown interface leaves the path as it is.
        let before = path.raw.clone();
        assert_eq!(path.set_router_alert(expected.len()), Err(Error::IndexOutOfRange));
        assert_eq!(path.raw, before);
    }

    #[test]
    fn router_alert_up_segment() {
        // Travel order is the stored order. The source AS is the last AS of the segment in construction direction.
        assert_router_alerts(
            &[Segment { cons_dir: false, peer: false, hops: 3 }],
            &[(11, 0), (21, 22), (0, 31)],
            &[(0, true), (1, false), (1, true), (2, false)],
        );
    }

    #[test]
    fn router_alert_down_segment() {
        assert_router_alerts(
            &[Segment { cons_dir: true, peer: false, hops: 3 }],
            &[(0, 41), (42, 43), (44, 0)],
            &[(0, false), (1, true), (1, false), (2, true)],
        );
    }

    #[test]
    fn router_alert_up_core_down_segments() {
        assert_router_alerts(
            &[
                Segment { cons_dir: false, peer: false, hops: 2 },
                Segment { cons_dir: false, peer: false, hops: 2 },
                Segment { cons_dir: true, peer: false, hops: 2 },
            ],
            &[(11, 0), (0, 12), (21, 0), (0, 22), (0, 31), (32, 0)],
            &[(0, true), (1, false), (2, true), (3, false), (4, false), (5, true)],
        );
    }

    #[test]
    fn router_alert_shortcut() {
        // The AS where the segments meet does not use the interfaces that lead to its parent, 12 and 14.
        assert_router_alerts(
            &[Segment { cons_dir: false, peer: false, hops: 2 }, Segment { cons_dir: true, peer: false, hops: 2 }],
            &[(11, 0), (12, 13), (14, 15), (16, 0)],
            &[(0, true), (1, false), (2, false), (3, true)],
        );
    }

    #[test]
    fn router_alert_peering() {
        // A peering link is used, so all interfaces of the hop fields where the segments meet are used.
        assert_router_alerts(
            &[Segment { cons_dir: false, peer: true, hops: 2 }, Segment { cons_dir: true, peer: true, hops: 2 }],
            &[(11, 0), (51, 52), (53, 54), (55, 0)],
            &[(0, true), (1, false), (1, true), (2, true), (2, false), (3, true)],
        );
    }

    #[test]
    fn router_alert_empty_path() {
        let mut path = Path::empty(Ia(1));
        assert_eq!(path.set_router_alert(0), Err(Error::PathTypeInvalid));
    }

    #[test]
    fn is_same_compares_interfaces() {
        let ifs = |ids: &[u64]| PathMetadata {
            interfaces: ids.iter().map(|&id| PathInterface { id, ia: Ia(1) }).collect(),
            ..Default::default()
        };
        let mut a = Path::new(Ia(1), Ia(2), PathType::Scion, vec![]);
        let mut b = a.clone();
        a.metadata = Some(ifs(&[1, 2]));
        b.metadata = Some(ifs(&[1, 2]));
        assert!(a.is_same(&b));
        b.metadata = Some(ifs(&[1, 3]));
        assert!(!a.is_same(&b));
        b.metadata = Some(ifs(&[1]));
        assert!(!a.is_same(&b));
        b.metadata = None;
        assert!(!a.is_same(&b));
    }

    #[test]
    fn display_shows_the_hops_and_the_mtu() {
        let ia = |s: &str| Ia::parse(s).unwrap();
        let mut path = Path::new(ia("1-ff00:0:110"), ia("1-ff00:0:112"), PathType::Scion, vec![]);
        assert_eq!(path.to_string(), "Hops: unknown (no metadata)");

        path.metadata = Some(PathMetadata {
            interfaces: vec![
                PathInterface { id: 1, ia: ia("1-ff00:0:110") },
                PathInterface { id: 2, ia: ia("1-ff00:0:111") },
                PathInterface { id: 3, ia: ia("1-ff00:0:111") },
                PathInterface { id: 4, ia: ia("1-ff00:0:112") },
            ],
            mtu: 1400,
            ..Default::default()
        });
        assert_eq!(path.to_string(), "Hops: [1-ff00:0:110 1>2 1-ff00:0:111 3>4 1-ff00:0:112] MTU: 1400");

        // A path between two neighbours has no intermediate AS
        path.metadata.as_mut().unwrap().interfaces.drain(1..3);
        assert_eq!(path.to_string(), "Hops: [1-ff00:0:110 1>4 1-ff00:0:112] MTU: 1400");

        assert_eq!(Path::empty(Ia(1)).to_string(), "Hops: Empty Path");
    }
}
