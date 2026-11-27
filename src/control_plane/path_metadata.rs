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

//! Path metadata: the interfaces of a path and the static information the ASes on it advertise.

use std::time::Duration;

use std::collections::HashMap;
use std::fmt::Write as _;

use crate::common::as_entry::AsEntry;
use crate::ia::Ia;

/// An interface identifier.
pub type IfId = u64;

/// An interface of an AS on a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PathInterface {
    pub id: IfId,
    pub ia: Ia,
}

/// Geographical coordinates of a router.
#[derive(Clone, Debug, PartialEq)]
pub struct GeoCoordinates {
    pub latitude: f32,
    pub longitude: f32,
    pub address: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u32)]
pub enum LinkType {
    #[default]
    Unspecified = 0,
    Direct = 1,
    MultiHop = 2,
    OpenNet = 3,
}

/// The metadata of a path.
///
/// The per-link/per-AS vectors are empty if no AS on the path advertised that kind of information (the C API returns
/// a NULL array then). Metadata built by [`PathMetadata::collect`] always has all of them: `latencies` and
/// `bandwidths` have one entry per hop between consecutive interfaces (`interfaces.len() - 1`), `geo` one per
/// interface, `link_types` one per link (`interfaces.len() / 2`), `internal_hops` one per intermediate AS
/// (`(interfaces.len() - 2) / 2`) and `notes` one per AS. `None` means the value is unknown (the C API uses
/// sentinels for that, see `scion_path.h`; a bandwidth or number of internal hops of 0 is unknown, too).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathMetadata {
    /// The ASes on the path, in the order of travel.
    pub ases: Vec<Ia>,
    /// The interfaces of the path, in pairs of the interface the path leaves an AS at and the interface it enters
    /// the next AS at.
    pub interfaces: Vec<PathInterface>,
    pub mtu: u32,
    /// The expiry time of the path as a Unix timestamp in seconds.
    pub expiry: i64,
    pub latencies: Vec<Option<Duration>>,
    pub bandwidths: Vec<Option<u64>>,
    pub geo: Vec<Option<GeoCoordinates>>,
    pub link_types: Vec<LinkType>,
    pub internal_hops: Vec<Option<u32>>,
    /// One note per AS (`ases`); the empty string if the AS advertised none. Distinct notes of one AS are joined with
    /// a newline.
    pub notes: Vec<String>,
}

type Key = (Ia, IfId);

fn key(i: &PathInterface) -> Key {
    (i.ia, i.id)
}

// The key of an undirected hop between two interfaces.
fn hop_key(a: Key, b: Key) -> (Key, Key) {
    if a > b { (b, a) } else { (a, b) }
}

// The id of an interface in an intra-AS map. The C library reads the 64 bit key as a 16 bit integer.
fn ifid16(id: IfId) -> IfId {
    IfId::from(id as u16)
}

impl PathMetadata {
    /// Collects the metadata of a path.
    ///
    /// `interfaces` are the interfaces of the path in pairs of the interface the path leaves an AS at and the interface
    /// it enters the next AS at. They must not be empty. `as_entries` are the AS entries of the path segments, whose
    /// static information provides the latencies, bandwidths, geographical coordinates, link types, internal hops
    /// and notes. `expiry` is a Unix timestamp in seconds.
    ///
    /// This is a slightly modified version of the path metadata collection algorithm used in the Go implementation:
    /// <https://github.com/scionproto/scion/blob/87e8ab847cda6343c83f22b653c77c94867c92c4/private/path/combinator/staticinfo_accumulator.go>
    pub fn collect(interfaces: &[PathInterface], as_entries: &[&AsEntry], mtu: u32, expiry: i64) -> PathMetadata {
        debug_assert!(interfaces.len() % 2 == 0);
        debug_assert!(!interfaces.is_empty());

        let mut remote: HashMap<Key, Key> = HashMap::new();
        for pair in interfaces.chunks_exact(2) {
            remote.insert(key(&pair[0]), key(&pair[1]));
            remote.insert(key(&pair[1]), key(&pair[0]));
        }

        let ases = collect_ases(interfaces);
        PathMetadata {
            notes: collect_notes(as_entries, &ases),
            ases,
            interfaces: interfaces.to_vec(),
            mtu,
            expiry,
            latencies: collect_latencies(interfaces, as_entries, &remote),
            bandwidths: collect_bandwidths(interfaces, as_entries, &remote),
            geo: collect_geo(interfaces, as_entries),
            link_types: collect_link_types(interfaces, as_entries, &remote),
            internal_hops: collect_internal_hops(interfaces, as_entries),
        }
    }

    /// The text `scion_path_metadata_print` prints.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        let _ = self.write_text(&mut out);
        out
    }

    /// Prints the metadata to stdout.
    pub fn print(&self) {
        print!("{}", self.to_text());
    }

    fn write_text(&self, out: &mut String) -> std::fmt::Result {
        writeln!(out, "ASes:")?;
        for ia in &self.ases {
            write!(out, "{}, ", ia)?;
        }
        writeln!(out)?;

        writeln!(out, "Interfaces:")?;
        for interface in &self.interfaces {
            write!(out, "{}, ", interface.id)?;
        }
        writeln!(out)?;

        writeln!(out, "MTU: {}", self.mtu)?;

        if let Some(expiry) = format_local_time(self.expiry) {
            writeln!(out, "Expiry: {}", expiry)?;
        }

        writeln!(out, "Latencies:")?;
        for i in 0..self.interfaces.len().saturating_sub(1) {
            write!(out, " {} > {}: ", self.interfaces[i].id, self.interfaces[i + 1].id)?;
            match self.latencies.get(i).copied().flatten() {
                None => write!(out, "unknown")?,
                Some(latency) => write!(out, "{} ms", latency.as_millis())?,
            }
            writeln!(out)?;
        }

        writeln!(out, "Bandwidths:")?;
        for i in 0..self.interfaces.len().saturating_sub(1) {
            write!(out, " {} > {}: ", self.interfaces[i].id, self.interfaces[i + 1].id)?;
            match self.bandwidths.get(i).copied().flatten() {
                None | Some(0) => write!(out, "unknown")?,
                Some(bandwidth) => write!(out, "{} kbit/s", bandwidth)?,
            }
            writeln!(out)?;
        }

        writeln!(out, "Geo:")?;
        for i in 0..self.interfaces.len() {
            write!(out, " {}: ", i)?;
            match self.geo.get(i).and_then(|g| g.as_ref()) {
                None => write!(out, "unknown")?,
                Some(geo) => {
                    write!(out, "{:.5},{:.5}", f64::from(geo.latitude), f64::from(geo.longitude))?;
                    if let Some(address) = &geo.address {
                        write!(out, " ({})", address)?;
                    }
                }
            }
            writeln!(out)?;
        }

        writeln!(out, "Link Types:")?;
        for i in 0..self.interfaces.len() / 2 {
            write!(out, " {} > {}: ", 2 * i, 2 * i + 1)?;
            match self.link_types.get(i).copied().unwrap_or_default() {
                LinkType::Unspecified => write!(out, "unknown")?,
                LinkType::Direct => write!(out, "direct")?,
                LinkType::MultiHop => write!(out, "multihop")?,
                LinkType::OpenNet => write!(out, "opennet")?,
            }
            writeln!(out)?;
        }

        writeln!(out, "Internal Hops:")?;
        for i in 0..self.interfaces.len().saturating_sub(2) / 2 {
            write!(out, " {}: ", self.interfaces[2 * i].ia)?;
            match self.internal_hops.get(i).copied().flatten() {
                None | Some(0) => write!(out, "unknown")?,
                Some(hops) => write!(out, "{}", hops)?,
            }
            writeln!(out)?;
        }

        writeln!(out, "Notes:")?;
        for (ia, note) in self.ases.iter().zip(&self.notes) {
            if !note.is_empty() {
                writeln!(out, " {}: \"{}\"", ia, note)?;
            }
        }
        Ok(())
    }
}

/// Formats a Unix timestamp like `strftime("%Y-%m-%d %H:%M:%S")` in the local time zone. Not every C library the
/// library runs with has `strftime`, so the fields are formatted here.
fn format_local_time(timestamp: i64) -> Option<String> {
    let time = timestamp as libc::time_t;
    // SAFETY: tm is plain old data; localtime_r only writes into the buffers we pass.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&time, &mut tm).is_null() {
            return None;
        }
        tm
    };
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        i64::from(tm.tm_year) + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    ))
}

fn collect_ases(interfaces: &[PathInterface]) -> Vec<Ia> {
    let len = interfaces.len() / 2 + 1;
    let mut ases = Vec::with_capacity(len);
    ases.push(interfaces[0].ia);
    for i in 1..len {
        ases.push(interfaces[2 * i - 1].ia);
    }
    ases
}

// The egress interface of an AS entry as the key of the C library: the egress interface of the hop field.
fn egress_key(entry: &AsEntry) -> Key {
    (entry.local, IfId::from(entry.hop_entry.hop_field.cons_egress))
}

// Keeps, per hop, the largest value.
fn add_max<T: PartialOrd + Copy>(map: &mut HashMap<(Key, Key), T>, a: Key, b: Key, value: T) {
    let k = hop_key(a, b);
    match map.get(&k) {
        Some(current) if !(*current < value) => {}
        _ => {
            map.insert(k, value);
        }
    }
}

fn collect_latencies(
    interfaces: &[PathInterface],
    as_entries: &[&AsEntry],
    remote: &HashMap<Key, Key>,
) -> Vec<Option<Duration>> {
    let mut hops: HashMap<(Key, Key), Duration> = HashMap::new();
    for entry in as_entries {
        let egress = egress_key(entry);
        if let Some(latency) = entry.extensions.static_info.as_ref().and_then(|s| s.latency.as_ref()) {
            // Egress to sibling child, core or peer interfaces
            for (id, value) in &latency.intra {
                add_max(&mut hops, egress, (entry.local, ifid16(*id)), *value);
            }
            // Local peer to remote peer interface
            for (id, value) in &latency.inter {
                let local = (entry.local, ifid16(*id));
                if let Some(remote_if) = remote.get(&local) {
                    add_max(&mut hops, local, *remote_if, *value);
                }
            }
        }
    }
    interfaces.windows(2).map(|w| hops.get(&hop_key(key(&w[0]), key(&w[1]))).copied()).collect()
}

fn collect_bandwidths(
    interfaces: &[PathInterface],
    as_entries: &[&AsEntry],
    remote: &HashMap<Key, Key>,
) -> Vec<Option<u64>> {
    let mut hops: HashMap<(Key, Key), u64> = HashMap::new();
    for entry in as_entries {
        let egress = egress_key(entry);
        if let Some(bandwidth) = entry.extensions.static_info.as_ref().and_then(|s| s.bandwidth.as_ref()) {
            for (id, value) in &bandwidth.intra {
                add_max(&mut hops, egress, (entry.local, ifid16(*id)), *value);
            }
            for (id, value) in &bandwidth.inter {
                let local = (entry.local, ifid16(*id));
                if let Some(remote_if) = remote.get(&local) {
                    add_max(&mut hops, local, *remote_if, *value);
                }
            }
        }
    }
    interfaces
        .windows(2)
        .map(|w| hops.get(&hop_key(key(&w[0]), key(&w[1]))).copied().filter(|b| *b != 0))
        .collect()
}

fn collect_geo(interfaces: &[PathInterface], as_entries: &[&AsEntry]) -> Vec<Option<GeoCoordinates>> {
    let mut geos: HashMap<Key, &GeoCoordinates> = HashMap::new();
    for entry in as_entries {
        if let Some(info) = &entry.extensions.static_info {
            for (id, geo) in &info.geo {
                geos.insert((entry.local, *id), geo);
            }
        }
    }
    interfaces.iter().map(|i| geos.get(&key(i)).map(|g| (*g).clone())).collect()
}

fn collect_link_types(
    interfaces: &[PathInterface],
    as_entries: &[&AsEntry],
    remote: &HashMap<Key, Key>,
) -> Vec<LinkType> {
    let mut hops: HashMap<(Key, Key), LinkType> = HashMap::new();
    for entry in as_entries {
        if let Some(info) = &entry.extensions.static_info {
            for (id, link_type) in &info.link_type {
                let local = (entry.local, ifid16(*id));
                if let Some(remote_if) = remote.get(&local) {
                    let k = hop_key(local, *remote_if);
                    match hops.get(&k) {
                        // Handle conflicts by using link type unspecified
                        Some(previous) if previous != link_type => {
                            hops.insert(k, LinkType::Unspecified);
                        }
                        Some(_) => {}
                        None => {
                            hops.insert(k, *link_type);
                        }
                    }
                }
            }
        }
    }
    interfaces
        .chunks_exact(2)
        .map(|w| hops.get(&hop_key(key(&w[0]), key(&w[1]))).copied().unwrap_or(LinkType::Unspecified))
        .collect()
}

fn collect_internal_hops(interfaces: &[PathInterface], as_entries: &[&AsEntry]) -> Vec<Option<u32>> {
    let mut hops: HashMap<(Key, Key), u32> = HashMap::new();
    for entry in as_entries {
        let egress = egress_key(entry);
        if let Some(info) = &entry.extensions.static_info {
            for (id, value) in &info.internal_hops {
                add_max(&mut hops, egress, (entry.local, ifid16(*id)), *value);
            }
        }
    }
    let len = interfaces.len().saturating_sub(2) / 2;
    (0..len)
        .map(|i| {
            hops.get(&hop_key(key(&interfaces[2 * i + 1]), key(&interfaces[2 * i + 2]))).copied().filter(|h| *h != 0)
        })
        .collect()
}

fn collect_notes(as_entries: &[&AsEntry], ases: &[Ia]) -> Vec<String> {
    let mut as_notes: HashMap<Ia, Vec<&str>> = HashMap::new();
    for entry in as_entries {
        if let Some(note) = entry.extensions.static_info.as_ref().and_then(|s| s.note.as_deref()) {
            let notes = as_notes.entry(entry.local).or_default();
            // only add non-duplicate string
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
    }
    ases.iter()
        .map(|ia| {
            let mut joined = String::new();
            for note in as_notes.get(ia).into_iter().flatten() {
                if joined.is_empty() {
                    joined = (*note).to_string();
                } else {
                    joined.push('\n');
                    joined.push_str(note);
                }
            }
            joined
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::as_entry::{LatencyInfo, BandwidthInfo, StaticInfoExtension};

    fn parse_ia(s: &str) -> Ia {
        Ia::parse(s).unwrap()
    }

    fn interface(ia: Ia, id: IfId) -> PathInterface {
        PathInterface { ia, id }
    }

    // An AS entry with no static info extension.
    fn make_as_entry(local: Ia, cons_egress: u16) -> AsEntry {
        let mut entry = AsEntry { local, mtu: 1400, ..Default::default() };
        entry.hop_entry.hop_field.cons_egress = cons_egress;
        entry
    }

    fn three_as_interfaces() -> (Ia, Ia, Ia, Vec<PathInterface>) {
        let as1 = parse_ia("1-ff00:0:110");
        let as2 = parse_ia("1-ff00:0:111");
        let as3 = parse_ia("1-ff00:0:112");
        let interfaces = vec![interface(as1, 100), interface(as2, 101), interface(as2, 102), interface(as3, 103)];
        (as1, as2, as3, interfaces)
    }

    #[test]
    fn test_path_metadata_minimal() {
        let (as1, as2, as3, interfaces) = three_as_interfaces();
        let entries = [make_as_entry(as1, 100), make_as_entry(as2, 102), make_as_entry(as3, 0)];
        let entry_refs: Vec<&AsEntry> = entries.iter().collect();

        let meta = PathMetadata::collect(&interfaces, &entry_refs, 1400, 1700000000);

        assert_eq!(meta.mtu, 1400);
        assert_eq!(meta.expiry, 1700000000);

        assert_eq!(meta.interfaces.len(), 4);
        assert_eq!(meta.interfaces[0], interface(as1, 100));
        assert_eq!(meta.interfaces[3], interface(as3, 103));

        assert_eq!(meta.ases, vec![as1, as2, as3]);

        // No AS entry has a static info extension, so every collected value reports "unset".
        assert_eq!(meta.latencies, vec![None; 3]);
        assert_eq!(meta.bandwidths, vec![None; 3]);
        assert_eq!(meta.link_types, vec![LinkType::Unspecified; 2]);
        assert_eq!(meta.internal_hops, vec![None]);
        assert_eq!(meta.geo, vec![None, None, None, None]);
        assert!(meta.notes.iter().all(|n| n.is_empty()));
        assert_eq!(meta.notes.len(), 3);
    }

    // AS2 (the middle AS, spanning interfaces[1..2]) sets latency, bandwidth, geo, link type, internal hops, and a
    // note. Verify each ends up at the right index, and everywhere else stays unset.
    //
    //   interfaces:   [0]100      [1]101   [2]102      [3]103
    //                  AS1 <------------>   <------------> AS3
    //                            AS2 (101 ingress, 102 egress)
    //
    //   link_types[0] = 100-101 (AS1-AS2)     link_types[1] = 102-103 (AS2-AS3)
    //   internal_hops[0] = 101-102 (within AS2, where latency/bandwidth are set too)
    #[test]
    fn test_path_metadata_static_info() {
        let (as1, as2, as3, interfaces) = three_as_interfaces();

        let mut as2_entry = make_as_entry(as2, 102);
        let ingress_ifid: IfId = 101;
        let mut si = StaticInfoExtension::default();

        // Latency/bandwidth/internal_hops between AS2's own ingress (101) and egress (102) interfaces: keyed by the
        // "other" (ingress) interface.
        let mut latency = LatencyInfo::default();
        latency.intra.insert(ingress_ifid, Duration::from_micros(5000));
        si.latency = Some(latency);

        let mut bandwidth = BandwidthInfo::default();
        bandwidth.intra.insert(ingress_ifid, 1000);
        si.bandwidth = Some(bandwidth);

        si.internal_hops.insert(ingress_ifid, 3);

        // Geo is keyed by the interface's own id: report it for AS2's egress interface (102).
        si.geo.insert(102, GeoCoordinates { latitude: 47.37, longitude: 8.55, address: None });

        // Link type is keyed by the interface's own id too, and resolved against its AS1-facing partner (100) to
        // fill link_types[0].
        si.link_type.insert(ingress_ifid, LinkType::Direct);

        si.note = Some("hello from AS2".to_string());
        as2_entry.extensions.static_info = Some(si);

        let entries = [make_as_entry(as1, 100), as2_entry, make_as_entry(as3, 0)];
        let entry_refs: Vec<&AsEntry> = entries.iter().collect();

        let meta = PathMetadata::collect(&interfaces, &entry_refs, 1400, 1700000000);

        // Only AS2's intra latency (keyed by its ingress ifid 101) was set above, which covers the AS2-internal
        // 101-102 hop, i.e. latencies[1]. AS1 and AS3 set nothing, so latencies[0] (AS1-AS2) and latencies[2]
        // (AS2-AS3) stay unset.
        assert_eq!(meta.latencies[0], None);
        assert_eq!(meta.latencies[1], Some(Duration::from_micros(5000)));
        assert_eq!(meta.latencies[2], None);

        assert_eq!(meta.bandwidths[0], None);
        assert_eq!(meta.bandwidths[1], Some(1000));
        assert_eq!(meta.bandwidths[2], None);

        assert_eq!(meta.internal_hops[0], Some(3));

        let geo = meta.geo[2].as_ref().unwrap();
        assert_eq!(geo.latitude, 47.37);
        assert_eq!(geo.longitude, 8.55);
        assert!(meta.geo[0].is_none());

        assert_eq!(meta.link_types[0], LinkType::Direct);
        assert_eq!(meta.link_types[1], LinkType::Unspecified);

        assert_eq!(meta.notes[1], "hello from AS2");
        assert!(meta.notes[0].is_empty());
    }

    // A duplicate note from the same AS is not repeated, but distinct notes from the same AS are joined with a newline.
    #[test]
    fn test_path_metadata_notes_merge_and_dedup() {
        let as1 = parse_ia("1-ff00:0:110");
        let as2 = parse_ia("1-ff00:0:111");
        let interfaces = vec![interface(as1, 10), interface(as2, 11)];

        let with_note = |note: &str| {
            let mut entry = make_as_entry(as1, 10);
            entry.extensions.static_info = Some(StaticInfoExtension { note: Some(note.to_string()), ..Default::default() });
            entry
        };
        let entries = [with_note("foo"), with_note("foo"), with_note("bar")];
        let entry_refs: Vec<&AsEntry> = entries.iter().collect();

        let meta = PathMetadata::collect(&interfaces, &entry_refs, 1400, 1700000000);

        assert_eq!(meta.notes[0], "foo\nbar");
        assert!(meta.notes[1].is_empty());
    }

    #[test]
    fn conflicting_link_types_are_unspecified_and_max_latency_wins() {
        let as1 = parse_ia("1-ff00:0:110");
        let as2 = parse_ia("1-ff00:0:111");
        let interfaces = vec![interface(as1, 10), interface(as2, 11)];

        let mut entry1 = make_as_entry(as1, 10);
        let mut si1 = StaticInfoExtension::default();
        si1.link_type.insert(10, LinkType::Direct);
        let mut lat1 = LatencyInfo::default();
        lat1.inter.insert(10, Duration::from_millis(3));
        si1.latency = Some(lat1);
        entry1.extensions.static_info = Some(si1);

        let mut entry2 = make_as_entry(as2, 0);
        let mut si2 = StaticInfoExtension::default();
        si2.link_type.insert(11, LinkType::OpenNet);
        let mut lat2 = LatencyInfo::default();
        lat2.inter.insert(11, Duration::from_millis(5));
        si2.latency = Some(lat2);
        entry2.extensions.static_info = Some(si2);

        let meta = PathMetadata::collect(&interfaces, &[&entry1, &entry2], 1400, 0);

        assert_eq!(meta.link_types, vec![LinkType::Unspecified]);
        assert_eq!(meta.latencies, vec![Some(Duration::from_millis(5))]);
        assert!(meta.internal_hops.is_empty());
    }

    #[test]
    fn text_has_the_sections_of_the_c_print() {
        let (as1, as2, as3, interfaces) = three_as_interfaces();
        let entries = [make_as_entry(as1, 100), make_as_entry(as2, 102), make_as_entry(as3, 0)];
        let entry_refs: Vec<&AsEntry> = entries.iter().collect();
        let text = PathMetadata::collect(&interfaces, &entry_refs, 1400, 1700000000).to_text();

        assert!(text.starts_with("ASes:\n1-ff00:0:110, 1-ff00:0:111, 1-ff00:0:112, \nInterfaces:\n100, 101, 102, 103, \nMTU: 1400\n"));
        assert!(text.contains("Latencies:\n 100 > 101: unknown\n 101 > 102: unknown\n 102 > 103: unknown\n"));
        assert!(text.contains("Geo:\n 0: unknown\n 1: unknown\n 2: unknown\n 3: unknown\n"));
        assert!(text.contains("Link Types:\n 0 > 1: unknown\n 2 > 3: unknown\n"));
        assert!(text.contains("Internal Hops:\n 1-ff00:0:110: unknown\n"));
        assert!(text.ends_with("Notes:\n"));
    }
}
