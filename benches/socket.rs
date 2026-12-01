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

//! The benchmarks of the sockets, the ones of csnet's `benchmarks/bench_socket.cc`. Run with `cargo bench`.
//!
//! Each iteration sends a packet over loopback and receives it in the same thread, so it measures the cost of one send
//! and one receive, without the scheduling of a second thread. The packets stay in the local AS, so they have an empty
//! path and need neither a control service nor a border router. `udp_send_recv` is the same with plain UDP sockets,
//! the difference is the cost of SCION.

use std::hint::black_box;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use scion::api::{Network, Socket, Topology};

const SIZES: [usize; 3] = [64, 512, 1400];

const TOPOLOGY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/benchmarks/topology.json");

// A lost packet fails the benchmark instead of blocking it
const TIMEOUT: Duration = Duration::from_secs(1);

fn loopback() -> SocketAddr {
    SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 0)
}

fn scion_send_recv(c: &mut Criterion) {
    let topology = Topology::from_file(TOPOLOGY).expect("cannot load the topology");
    let ia = topology.local_ia();
    let network = Network::from(topology);
    let mut sender = Socket::new(&network).expect("cannot create the sender");
    let mut receiver = Socket::new(&network).expect("cannot create the receiver");
    sender.bind(loopback()).expect("cannot bind the sender");
    receiver.bind(loopback()).expect("cannot bind the receiver");
    receiver.set_read_timeout(Some(TIMEOUT)).expect("cannot set the receive timeout");
    let addr = receiver.local_addr().expect("cannot get the address of the receiver");

    let data = [0u8; 1500];
    let mut buf = [0u8; 1500];
    let mut group = c.benchmark_group("scion_send_recv");
    for size in SIZES {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, &size| {
            b.iter(|| {
                assert_eq!(sender.send_to(black_box(&data[..size]), addr, ia), Ok(size), "cannot send a packet");
                assert_eq!(receiver.recv(black_box(&mut buf)), Ok(size), "cannot receive a packet");
            })
        });
    }
    group.finish();
}

fn udp_send_recv(c: &mut Criterion) {
    let sender = UdpSocket::bind(loopback()).expect("cannot bind the sender");
    let receiver = UdpSocket::bind(loopback()).expect("cannot bind the receiver");
    receiver.set_read_timeout(Some(TIMEOUT)).expect("cannot set the receive timeout");
    let addr = receiver.local_addr().expect("cannot get the address of the receiver");

    let data = [0u8; 1500];
    let mut buf = [0u8; 1500];
    let mut group = c.benchmark_group("udp_send_recv");
    for size in SIZES {
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), &size, |b, &size| {
            b.iter(|| {
                assert_eq!(sender.send_to(black_box(&data[..size]), addr).ok(), Some(size), "cannot send a packet");
                assert_eq!(receiver.recv(black_box(&mut buf)).ok(), Some(size), "cannot receive a packet");
            })
        });
    }
    group.finish();
}

criterion_group!(benches, scion_send_recv, udp_send_recv);
criterion_main!(benches);
