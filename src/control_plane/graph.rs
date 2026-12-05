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

//! Path construction: builds the paths between two ASes from path segments.
//!
//! The segments are put into a directed multigraph whose vertices are ASes (or peering links) and whose edges are the
//! ways a segment can be traversed. All paths from the source to the destination are then extracted and converted to
//! SCION paths. This is a port of the algorithm of the Go implementation
//! (<https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go>) the way csnet implements it, so
//! that the resulting paths come in the same order.

use std::collections::VecDeque;

use crate::common::as_entry::AsEntry;
use crate::common::hop_field::HopField;
use crate::common::info_field::InfoField;
use crate::common::path_segment::{PathSegment, SegmentType};
use crate::control_plane::path_metadata::{PathInterface, PathMetadata};
use crate::control_plane::topology::Topology;
use crate::data_plane::path::{MetaHdr, Path, PathHeader, PathType};
use crate::error::{Error, Result};
use crate::ia::Ia;

// Internally used types

struct InputSegment<'a> {
    segment: &'a PathSegment,
    kind: SegmentType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Vertex {
    ia: Ia,
    // For peering:
    up_ia: Ia,
    up_ifid: u16,
    down_ia: Ia,
    down_ifid: u16,
}

impl Vertex {
    fn from_ia(ia: Ia) -> Vertex {
        Vertex { ia, up_ia: Ia(0), up_ifid: 0, down_ia: Ia(0), down_ifid: 0 }
    }

    fn from_peer(up_ia: Ia, up_ifid: u16, down_ia: Ia, down_ifid: u16) -> Vertex {
        Vertex { ia: Ia(0), up_ia, up_ifid, down_ia, down_ifid }
    }

    fn reverse(&mut self) {
        std::mem::swap(&mut self.up_ia, &mut self.down_ia);
        std::mem::swap(&mut self.up_ifid, &mut self.down_ifid);
    }
}

#[derive(Clone, Copy, Debug)]
struct Edge {
    weight: usize,
    shortcut: usize,
    peer: u16,
}

#[derive(Clone, Copy)]
struct SolutionEdge {
    edge: Edge,
    segment: usize,
}

struct PathSolution {
    edges: Vec<SolutionEdge>,
    current_vertex: Vertex,
    current_seg: Option<usize>,
    cost: usize,
}

// The directed multigraph. All the levels keep the order of insertion, which determines the order the paths are
// found in: source vertex -> destination vertex -> input segment -> edge.
#[derive(Default)]
struct Dmg {
    nodes: Vec<(Vertex, Vec<(Vertex, Vec<(usize, Edge)>)>)>,
}

impl Dmg {
    fn add_edge(&mut self, src: Vertex, dst: Vertex, segment: usize, edge: Edge) {
        let src_pos = match self.nodes.iter().position(|(v, _)| *v == src) {
            Some(pos) => pos,
            None => {
                self.nodes.push((src, Vec::new()));
                self.nodes.len() - 1
            }
        };
        let dsts = &mut self.nodes[src_pos].1;
        let dst_pos = match dsts.iter().position(|(v, _)| *v == dst) {
            Some(pos) => pos,
            None => {
                dsts.push((dst, Vec::new()));
                dsts.len() - 1
            }
        };
        let edges = &mut dsts[dst_pos].1;
        match edges.iter_mut().find(|(seg, _)| *seg == segment) {
            Some(entry) => entry.1 = edge,
            None => edges.push((segment, edge)),
        }
    }

    fn node(&self, vertex: &Vertex) -> Option<&Vec<(Vertex, Vec<(usize, Edge)>)>> {
        self.nodes.iter().find(|(v, _)| v == vertex).map(|(_, dsts)| dsts)
    }
}

// dmg Construction

fn traverse_segment(graph: &mut Dmg, index: usize, input: &InputSegment) -> Result<()> {
    let as_entries = &input.segment.as_entries;
    let len = as_entries.len();

    if len == 0 {
        return Err(Error::Generic);
    }

    if input.kind == SegmentType::Core {
        let src = Vertex::from_ia(as_entries[len - 1].local);
        let dst = Vertex::from_ia(as_entries[0].local);
        graph.add_edge(src, dst, index, Edge { weight: len - 1, shortcut: 0, peer: 0 });
        return Ok(());
    }

    struct Tuple {
        src: Vertex,
        dst: Vertex,
        peer: u16,
    }

    let pinned_ia = as_entries[len - 1].local;
    for i in (1..=len).rev() {
        let current = &as_entries[i - 1];
        let current_ia = current.local;
        let mut tuples = Vec::new();

        if i != len {
            tuples.push(Tuple { src: Vertex::from_ia(pinned_ia), dst: Vertex::from_ia(current_ia), peer: 0 });
        }

        // Peer Entries
        for (j, peer_entry) in current.peer_entries.iter().enumerate() {
            let ingress = peer_entry.hop_field.cons_ingress;
            let remote = peer_entry.peer_interface;
            tuples.push(Tuple {
                src: Vertex::from_ia(pinned_ia),
                dst: Vertex::from_peer(current_ia, ingress, peer_entry.peer, remote),
                peer: (j + 1) as u16,
            });
        }

        for mut t in tuples {
            let mut weight = len - i;

            if input.kind == SegmentType::Down {
                t.dst.reverse();
                std::mem::swap(&mut t.src, &mut t.dst);
                if t.peer != 0 {
                    weight += 1;
                }
            }
            graph.add_edge(t.src, t.dst, index, Edge { weight, shortcut: i - 1, peer: t.peer });
        }
    }
    Ok(())
}

fn new_dmg<'a>(
    ups: &'a [PathSegment],
    cores: &'a [PathSegment],
    downs: &'a [PathSegment],
) -> Result<(Dmg, Vec<InputSegment<'a>>)> {
    let mut graph = Dmg::default();
    let mut inputs = Vec::new();

    let all = ups
        .iter()
        .map(|s| (s, SegmentType::Up))
        .chain(cores.iter().map(|s| (s, SegmentType::Core)))
        .chain(downs.iter().map(|s| (s, SegmentType::Down)));
    for (segment, kind) in all {
        inputs.push(InputSegment { segment, kind });
        let index = inputs.len() - 1;
        traverse_segment(&mut graph, index, &inputs[index])?;
    }
    Ok((graph, inputs))
}

// Path Extraction

fn valid_next_seg(current: Option<&InputSegment>, next: &InputSegment) -> bool {
    match current {
        // If we have no current segment, any segment can be first.
        None => true,
        Some(current) => match current.kind {
            SegmentType::Up => matches!(next.kind, SegmentType::Core | SegmentType::Down),
            SegmentType::Core => next.kind == SegmentType::Down,
            _ => false,
        },
    }
}

// Determines if the path solution a is 'less' than b. This is determined in order: number of hops, number of
// segments, segment IDs, shortcut index and peer entry index.
fn path_sol_less(a: &PathSolution, b: &PathSolution, inputs: &[InputSegment]) -> bool {
    // number of hops
    if a.cost != b.cost {
        return a.cost < b.cost;
    }

    // number of segments
    if a.edges.len() != b.edges.len() {
        return a.edges.len() < b.edges.len();
    }

    for (edge_a, edge_b) in a.edges.iter().zip(&b.edges) {
        // segment IDs
        let id_a = inputs[edge_a.segment].segment.info.segment_id;
        let id_b = inputs[edge_b.segment].segment.info.segment_id;
        if id_a != id_b {
            return id_a < id_b;
        }

        // shortcut index
        if edge_a.edge.shortcut != edge_b.edge.shortcut {
            return edge_a.edge.shortcut < edge_b.edge.shortcut;
        }

        // peer entry index
        if edge_a.edge.peer != edge_b.edge.peer {
            return edge_a.edge.peer < edge_b.edge.peer;
        }
    }
    false
}

// The selection sort of csnet. It is not stable, which matters for solutions that compare equal.
fn sort_path_solutions(paths: &mut [PathSolution], inputs: &[InputSegment]) {
    for pos in 0..paths.len() {
        let mut candidate = pos;
        for test in pos + 1..paths.len() {
            if path_sol_less(&paths[test], &paths[candidate], inputs) {
                candidate = test;
            }
        }
        if candidate != pos {
            paths.swap(candidate, pos);
        }
    }
}

// Extracts all available paths from a source IA to a destination IA in a given dmg.
fn get_paths_from_graph(
    dmg: &Dmg,
    inputs: &[InputSegment],
    src_ia: Ia,
    dst_ia: Ia,
) -> Result<Vec<PathSolution>> {
    let src = Vertex::from_ia(src_ia);
    if dmg.node(&src).is_none() {
        return Err(Error::NoPaths);
    }
    let dst = Vertex::from_ia(dst_ia);

    let mut paths = Vec::new();
    let mut queue = VecDeque::new();
    queue.push_back(PathSolution { edges: Vec::new(), current_vertex: src, current_seg: None, cost: 0 });

    while let Some(current) = queue.pop_front() {
        let Some(dsts) = dmg.node(&current.current_vertex) else { continue };

        for (next_vertex, edges) in dsts {
            for (seg, edge) in edges {
                let current_seg = current.current_seg.map(|s| &inputs[s]);
                if !valid_next_seg(current_seg, &inputs[*seg]) {
                    continue;
                }

                let mut new_edges = current.edges.clone();
                new_edges.push(SolutionEdge { edge: *edge, segment: *seg });
                let solution = PathSolution {
                    edges: new_edges,
                    current_vertex: *next_vertex,
                    current_seg: Some(*seg),
                    cost: current.cost + edge.weight,
                };

                if dst == *next_vertex {
                    paths.push(solution);
                } else {
                    queue.push_back(solution);
                }
            }
        }
    }

    sort_path_solutions(&mut paths, inputs);
    Ok(paths)
}

// Convert path solution to path

// Implementation of https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L500
// Comments also mostly taken from the Go implementation.
fn calculate_beta(sol_edge: &SolutionEdge, inputs: &[InputSegment]) -> u16 {
    // If this is a peer hop, we need to set beta[i] = beta[i+1]. That is, the SegID
    // accumulator must correspond to the next (in construction order) hop.
    //
    // This is because this peering hop has a MAC that chains to its non-peering
    // counterpart, the same as what the next hop (in construction order) chains to.
    // So both this and the next hop are to be validated from the same SegID
    // accumulator value: the one for the *next* hop, calculated on the regular
    // non-peering segment.
    //
    // Note that, when traversing peer hops, the SegID accumulator is left untouched for the
    // next router on the path to use.
    let input = &inputs[sol_edge.segment];
    let index = if input.kind == SegmentType::Down {
        sol_edge.edge.shortcut + usize::from(sol_edge.edge.peer != 0)
    } else {
        // Last entry is not used.
        let index = input.segment.as_entries.len() - 1;
        if index == sol_edge.edge.shortcut && sol_edge.edge.peer != 0 { index + 1 } else { index }
    };
    let mut beta = input.segment.info.segment_id;
    for entry in &input.segment.as_entries[..index] {
        let mac = entry.hop_entry.hop_field.mac;
        beta ^= u16::from_be_bytes([mac[0], mac[1]]);
    }
    beta
}

// Converts a path solution into a path. Implementation of
// https://github.com/scionproto/scion/blob/master/private/path/combinator/graph.go#L313
fn path_solution_to_path(solution: &PathSolution, inputs: &[InputSegment], topology: &Topology) -> Result<Path> {
    let mut mtu = u16::MAX;
    let mut expiry = i64::MAX;
    let mut segments: Vec<(InfoField, Vec<HopField>)> = Vec::new();
    let mut all_interfaces: Vec<PathInterface> = Vec::new();
    let mut all_as_entries: Vec<&AsEntry> = Vec::new();

    for sol_edge in &solution.edges {
        let input = &inputs[sol_edge.segment];
        let as_entries = &input.segment.as_entries;
        let shortcut = sol_edge.edge.shortcut;

        let mut hops: Vec<HopField> = Vec::new();
        let mut interfaces: Vec<PathInterface> = Vec::new();
        let mut entries: Vec<&AsEntry> = Vec::new();
        let mut min_exp_time = u8::MAX;

        // Segments are in construction order, regardless of whether they're up or down segments. We traverse them
        // FROM THE END. So, in reverse forwarding order for down segments and in forwarding order for up segments.
        // We go through each AS entry, starting from the last one until we find a shortcut (which can be 0, meaning
        // the end of the segment).
        for i in (shortcut + 1..=as_entries.len()).rev() {
            let is_shortcut = i - 1 == shortcut && shortcut != 0;
            let is_peer = i - 1 == shortcut && sol_edge.edge.peer != 0;
            let as_entry = &as_entries[i - 1];
            entries.push(as_entry);

            let (hop_field, link_mtu) = if !is_peer {
                let hop_entry = &as_entry.hop_entry;
                (hop_entry.hop_field, hop_entry.ingress_mtu)
            } else {
                let peer = as_entry.peer_entries.get(usize::from(sol_edge.edge.peer) - 1).ok_or(Error::Generic)?;
                (peer.hop_field, peer.peer_mtu)
            };
            let hop_field = HopField {
                ingress_router_alert: false,
                egress_router_alert: false,
                exp_time: hop_field.exp_time,
                cons_ingress: hop_field.cons_ingress,
                cons_egress: hop_field.cons_egress,
                mac: hop_field.mac,
            };

            // We directly keep a global list and not a list per segment.
            if hop_field.cons_egress != 0 {
                interfaces.push(PathInterface { id: u64::from(hop_field.cons_egress), ia: as_entry.local });
            }
            if hop_field.cons_ingress != 0 && (!is_shortcut || is_peer) {
                interfaces.push(PathInterface { id: u64::from(hop_field.cons_ingress), ia: as_entry.local });
            }

            hops.push(hop_field);

            mtu = mtu.min(as_entry.mtu);
            if link_mtu != 0 && link_mtu < mtu {
                mtu = link_mtu;
            }
            min_exp_time = min_exp_time.min(hop_field.exp_time);
        }

        // Put the hops in forwarding order. Needed for down segments since we collected hops from the end, just like
        // for up segments.
        if input.kind == SegmentType::Down {
            hops.reverse();
            interfaces.reverse();
            entries.reverse();
        }

        // Note: The current Go implementation inconsistently uses both uint32 and int64 for the timestamp. According
        // to the proto definition the timestamp can be a 64-bit signed integer. However, in the SCION dataplane
        // specification of the Path Info Field the timestamp can only be represented with 32 bits on the wire. Hence,
        // we downcast the timestamp to a 32-bit unsigned integer here.
        let info = InfoField {
            peer: sol_edge.edge.peer != 0,
            cons_dir: input.kind == SegmentType::Down,
            seg_id: calculate_beta(sol_edge, inputs),
            timestamp: input.segment.info.timestamp as u32,
        };

        segments.push((info, hops));
        all_interfaces.extend(interfaces);
        all_as_entries.extend(entries);

        // Expiry calculation defined in https://docs.scion.org/en/latest/protocols/scion-header.html#hop-field
        let curr_expiry = i64::from(info.timestamp) + ((1 + i64::from(min_exp_time)) * (24 * 60 * 60) / 256);
        expiry = expiry.min(curr_expiry);
    }

    // Set First Hop IFID
    let first = all_interfaces.first().ok_or(Error::NoPaths)?;
    let underlay = topology.next_underlay_hop(first.id)?;

    let metadata = PathMetadata::collect(&all_interfaces, &all_as_entries, u32::from(mtu), expiry);

    // Create raw path
    if segments.len() > 3 {
        return Err(Error::Generic);
    }
    let mut meta = MetaHdr::default();
    let mut header = PathHeader::default();
    for (i, (info, hops)) in segments.into_iter().enumerate() {
        meta.seg_len[i] = hops.len() as u8;
        header.info_fields.push(info);
        header.hop_fields.extend(hops);
    }
    header.meta = meta;

    let mut path = Path::new(Ia(0), Ia(0), PathType::Scion, header.serialize());
    path.underlay_next_hop = Some(underlay);
    path.metadata = Some(metadata);
    path.weight = solution.cost as u32;
    Ok(path)
}

fn contains_loop(path: &Path) -> bool {
    let Some(meta) = &path.metadata else { return false };
    if meta.interfaces.len() < 2 {
        return false;
    }

    for outer in 1..meta.interfaces.len() {
        let current = &meta.interfaces[outer];
        let mut duplicate_seen = false;
        for test in &meta.interfaces[..outer] {
            if test.ia == current.ia {
                if duplicate_seen {
                    return true;
                }
                duplicate_seen = true;
            }
        }
    }
    false
}

fn solutions_to_paths(
    solutions: &[PathSolution],
    inputs: &[InputSegment],
    src: Ia,
    dst: Ia,
    topology: &Topology,
) -> Result<Vec<Path>> {
    let mut ifids_list: Vec<Vec<u64>> = Vec::new();
    let mut paths = Vec::new();

    for solution in solutions {
        // path_solution_to_path might fail, in that case the current path is likely garbage. We just ignore it, some
        // other conversions might have worked, giving as still a list of usable paths.
        let Ok(mut path) = path_solution_to_path(solution, inputs, topology) else { continue };
        path.src = src;
        path.dst = dst;

        // To compare paths, we use the list of ifids.
        let ifids: Vec<u64> =
            path.metadata.as_ref().map(|m| m.interfaces.iter().map(|i| i.id).collect()).unwrap_or_default();
        if ifids_list.contains(&ifids) || contains_loop(&path) {
            continue;
        }
        ifids_list.push(ifids);
        paths.push(path);
    }

    if paths.is_empty() { Err(Error::NoPaths) } else { Ok(paths) }
}

/// Builds the available paths between two ASes given the available segments.
///
/// `opt` are the path fetching options, 0 if no flags should be used. Returns `Error::NoPaths` if there is no path.
pub fn build_paths(
    src: Ia,
    dst: Ia,
    topology: &Topology,
    ups: &[PathSegment],
    cores: &[PathSegment],
    downs: &[PathSegment],
    opt: u32,
) -> Result<Vec<Path>> {
    let _ = opt;
    let (dmg, inputs) = new_dmg(ups, cores, downs)?;
    let solutions = get_paths_from_graph(&dmg, &inputs, src, dst)?;
    solutions_to_paths(&solutions, &inputs, src, dst, topology)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::*;
    use crate::addr::AddrFamily;
    use crate::common::as_entry::{HopEntry, PeerEntry};
    use crate::control_plane::topology::BorderRouter;
    use crate::common::path_segment::SegmentInfo;

    fn parse_ia(s: &str) -> Ia {
        Ia::parse(s).unwrap()
    }

    // A topology with a single border router reachable via ifid.
    fn make_topology(local_ia: Ia, ifid: u64) -> Topology {
        let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        Topology {
            ia: local_ia,
            local_core: false,
            local_addr_family: AddrFamily::Inet,
            border_routers: vec![BorderRouter { ifids: vec![ifid], addr }],
            control_plane: crate::control_plane::control_service::ControlService::new(addr),
        }
    }

    fn make_as_entry(local: Ia, cons_ingress: u16, cons_egress: u16) -> AsEntry {
        AsEntry {
            local,
            hop_entry: HopEntry {
                hop_field: HopField { exp_time: 63, cons_ingress, cons_egress, ..Default::default() },
                ingress_mtu: 1400,
            },
            mtu: 1400,
            ..Default::default()
        }
    }

    // A CORE segment directly connecting src to dst. build_paths() internally builds the edge from the last
    // as_entries slot to the first, so src goes at index 1 and dst at index 0.
    fn make_direct_core_segment(src: Ia, dst: Ia, ifid: u16) -> PathSegment {
        PathSegment {
            info: SegmentInfo { timestamp: 1700000000, segment_id: 1 },
            as_entries: vec![make_as_entry(dst, ifid, 0), make_as_entry(src, 0, ifid)],
        }
    }

    #[test]
    fn test_graph_direct_core_path() {
        let src = parse_ia("1-ff00:0:110");
        let dst = parse_ia("1-ff00:0:111");
        let ifid = 100;

        let topo = make_topology(src, u64::from(ifid));
        let segment = make_direct_core_segment(src, dst, ifid);

        let paths = build_paths(src, dst, &topo, &[], &[segment], &[], 0).unwrap();

        assert_eq!(paths.len(), 1);
        let path = &paths[0];
        assert_eq!(path.src, src);
        assert_eq!(path.dst, dst);
        assert_eq!(path.path_type, PathType::Scion);
        assert_eq!(path.weight, 1);
        assert_eq!(path.metadata.as_ref().unwrap().interfaces.len(), 2);
    }

    // Regression test: hop fields with no interface IDs used to crash with a NULL deref. Such a path is now rejected,
    // like any other search that yields no usable path.
    #[test]
    fn test_graph_all_zero_hop_fields() {
        let src = parse_ia("1-ff00:0:110");
        let dst = parse_ia("1-ff00:0:111");

        let topo = make_topology(src, 100);
        let segment = make_direct_core_segment(src, dst, 0);

        let result = build_paths(src, dst, &topo, &[], &[segment], &[], 0);

        assert_eq!(result.unwrap_err(), Error::NoPaths);
    }

    // With no segments at all, src never appears in the graph, so the whole call fails with NoPaths rather than just
    // yielding an empty path list.
    #[test]
    fn test_graph_no_segments() {
        let src = parse_ia("1-ff00:0:110");
        let dst = parse_ia("1-ff00:0:111");

        let topo = make_topology(src, 100);

        let result = build_paths(src, dst, &topo, &[], &[], &[], 0);

        assert_eq!(result.unwrap_err(), Error::NoPaths);
    }

    #[test]
    fn segment_without_as_entries_is_an_error() {
        let src = parse_ia("1-ff00:0:110");
        let topo = make_topology(src, 100);
        let result = build_paths(src, src, &topo, &[], &[PathSegment::default()], &[], 0);
        assert_eq!(result.unwrap_err(), Error::Generic);
    }

    // up segment: leaf (111) -> core (110), down segment: core (110) -> leaf (112).
    // AS entries are in construction order: the core first.
    fn up_and_down_segments() -> (PathSegment, PathSegment) {
        let core = parse_ia("1-ff00:0:110");
        let leaf_a = parse_ia("1-ff00:0:111");
        let leaf_b = parse_ia("1-ff00:0:112");
        let up = PathSegment {
            info: SegmentInfo { timestamp: 1700000000, segment_id: 7 },
            as_entries: vec![make_as_entry(core, 0, 11), make_as_entry(leaf_a, 21, 0)],
        };
        let down = PathSegment {
            info: SegmentInfo { timestamp: 1700000000, segment_id: 9 },
            as_entries: vec![make_as_entry(core, 0, 12), make_as_entry(leaf_b, 22, 0)],
        };
        (up, down)
    }

    #[test]
    fn up_and_down_path() {
        let leaf_a = parse_ia("1-ff00:0:111");
        let leaf_b = parse_ia("1-ff00:0:112");
        let core = parse_ia("1-ff00:0:110");
        let topo = make_topology(leaf_a, 21);
        let (up, down) = up_and_down_segments();

        let paths = build_paths(leaf_a, leaf_b, &topo, &[up], &[], &[down], 0).unwrap();

        assert_eq!(paths.len(), 1);
        let path = &paths[0];
        assert_eq!(path.weight, 2);
        let meta = path.metadata.as_ref().unwrap();
        assert_eq!(meta.mtu, 1400);
        let interfaces: Vec<(u64, Ia)> = meta.interfaces.iter().map(|i| (i.id, i.ia)).collect();
        assert_eq!(interfaces, vec![(21, leaf_a), (11, core), (12, core), (22, leaf_b)]);
        assert_eq!(meta.ases, vec![leaf_a, core, leaf_b]);
        assert_eq!(path.underlay_next_hop, Some("0.0.0.0:0".parse().unwrap()));

        let header = PathHeader::deserialize(&path.raw).unwrap();
        assert_eq!(header.meta.seg_len, [2, 2, 0]);
        assert_eq!(header.info_fields.len(), 2);
        assert!(!header.info_fields[0].cons_dir);
        assert!(header.info_fields[1].cons_dir);
        assert_eq!(header.info_fields[0].timestamp, 1700000000);
        // Hop fields are in forwarding order: leaf A, core, core, leaf B
        let egress: Vec<(u16, u16)> = header.hop_fields.iter().map(|h| (h.cons_ingress, h.cons_egress)).collect();
        assert_eq!(egress, vec![(21, 0), (0, 11), (0, 12), (22, 0)]);
        // expiry: timestamp + (1 + 63) * 86400 / 256
        assert_eq!(meta.expiry, 1700000000 + 64 * 86400 / 256);
    }

    #[test]
    fn peering_path_is_found_and_is_shorter() {
        // leaf A (111) and leaf B (112) peer. Both are below the core 110.
        let core = parse_ia("1-ff00:0:110");
        let leaf_a = parse_ia("1-ff00:0:111");
        let leaf_b = parse_ia("1-ff00:0:112");
        let mut topo = make_topology(leaf_a, 21);
        topo.border_routers[0].ifids.push(31);

        let mut a_entry = make_as_entry(leaf_a, 21, 0);
        a_entry.peer_entries.push(PeerEntry {
            hop_field: HopField { exp_time: 63, cons_ingress: 31, cons_egress: 0, ..Default::default() },
            peer: leaf_b,
            peer_interface: 32,
            peer_mtu: 1300,
        });
        let mut b_entry = make_as_entry(leaf_b, 22, 0);
        b_entry.peer_entries.push(PeerEntry {
            hop_field: HopField { exp_time: 63, cons_ingress: 32, cons_egress: 0, ..Default::default() },
            peer: leaf_a,
            peer_interface: 31,
            peer_mtu: 1300,
        });
        let up = PathSegment {
            info: SegmentInfo { timestamp: 1700000000, segment_id: 7 },
            as_entries: vec![make_as_entry(core, 0, 11), a_entry],
        };
        let down = PathSegment {
            info: SegmentInfo { timestamp: 1700000000, segment_id: 9 },
            as_entries: vec![make_as_entry(core, 0, 12), b_entry],
        };

        let paths = build_paths(leaf_a, leaf_b, &topo, &[up], &[], &[down], 0).unwrap();

        // The peering path (weight 1) is found; the path through the core (weight 2) is ordered after it.
        assert_eq!(paths.len(), 2);
        assert_eq!(paths[0].weight, 1);
        assert_eq!(paths[1].weight, 2);
        let meta = paths[0].metadata.as_ref().unwrap();
        let ids: Vec<u64> = meta.interfaces.iter().map(|i| i.id).collect();
        assert_eq!(ids, vec![31, 32]);
        assert_eq!(meta.mtu, 1300);
        let header = PathHeader::deserialize(&paths[0].raw).unwrap();
        assert!(header.info_fields.iter().all(|i| i.peer));
    }
}
