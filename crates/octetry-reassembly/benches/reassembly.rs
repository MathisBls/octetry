//! Cost per packet of each step, on inputs already decoded.
#![allow(missing_docs)]

use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use octetry_core::{Address, Timestamp};
use octetry_reassembly::{
    ConversationId, ConversationTable, Defragmenter, Direction, Endpoint, IpFragment, PacketInfo,
    TcpFlags, TcpHeader, TcpReassembler, TcpSegment, Traffic, Transport,
};
use std::hint::black_box;

const PACKETS: u32 = 10_000;
const MSS: u32 = 1448;
const NOW: Timestamp = Timestamp { secs: 0, nanos: 0 };

fn endpoint(host: u32, port: u16) -> Endpoint {
    Endpoint { address: Address::Ipv4(host.into()), port }
}

fn conversations(c: &mut Criterion) {
    let mut group = c.benchmark_group("conversations");
    group.throughput(Throughput::Elements(PACKETS.into()));
    for flows in [1, 1000, PACKETS] {
        let packets: Vec<_> = (0..PACKETS)
            .map(|i| PacketInfo {
                number: i.into(),
                timestamp: NOW,
                source: endpoint(i % flows, 50_000),
                destination: endpoint(u32::MAX, 443),
                transport: Transport::TCP,
                traffic: Traffic::packet(1514),
                tcp: Some(TcpHeader { seq: i, ack: 0, flags: TcpFlags::ACK }),
            })
            .collect();
        group.bench_function(format!("{flows}_flows"), |b| {
            b.iter_batched_ref(
                ConversationTable::default,
                |table| {
                    for packet in &packets {
                        black_box(table.observe(packet));
                    }
                },
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

fn streams(c: &mut Criterion) {
    let payload = vec![0x5A; 1448];
    let segment = |rank: u32| TcpSegment {
        number: rank.into(),
        timestamp: NOW,
        header: TcpHeader { seq: rank * MSS, ack: 0, flags: TcpFlags::ACK },
        payload: &payload,
        wire_len: MSS,
    };
    // (conversation, position in its stream)
    type Order = fn(u32) -> (u32, u32);
    let cases: [(&str, Order); 4] = [
        ("in_order", |i| (0, i)),
        // The first segment anchors the stream, then every pair is swapped.
        ("swapped_pairs", |i| (0, if i == 0 { 0 } else { ((i - 1) ^ 1) + 1 })),
        ("every_segment_twice", |i| (0, i / 2)),
        ("1000_streams", |i| (i % 1000, i / 1000)),
    ];
    let mut group = c.benchmark_group("tcp_1448_bytes");
    group.throughput(Throughput::Bytes(u64::from(PACKETS) * u64::from(MSS)));
    for (name, order) in cases {
        group.bench_function(name, |b| {
            b.iter_batched_ref(
                TcpReassembler::default,
                |reassembler| {
                    for i in 0..PACKETS {
                        let (id, rank) = order(i);
                        let id = ConversationId(id);
                        reassembler.push(id, Direction::AToB, &segment(rank), &mut |event| {
                            black_box(event);
                        });
                    }
                },
                BatchSize::LargeInput,
            );
        });
    }
    group.finish();
}

fn fragments(c: &mut Criterion) {
    let payload = vec![0x5A; 1480];
    let mut group = c.benchmark_group("ip");
    group.throughput(Throughput::Elements(PACKETS.into()));
    group.bench_function("4_fragments_of_1480_bytes", |b| {
        b.iter_batched_ref(
            Defragmenter::default,
            |defragmenter| {
                for i in 0..PACKETS {
                    let fragment = IpFragment {
                        number: i.into(),
                        timestamp: NOW,
                        source: Address::Ipv4([10, 0, 0, 1].into()),
                        destination: Address::Ipv4([10, 0, 0, 2].into()),
                        id: i / 4,
                        protocol: 17,
                        offset: i % 4 * 1480,
                        more: i % 4 != 3,
                        payload: &payload,
                        wire_len: 1480,
                        packet_len: 1514,
                    };
                    let _ = black_box(defragmenter.push(&fragment));
                }
            },
            BatchSize::LargeInput,
        );
    });
    group.finish();
}

criterion_group!(benches, conversations, streams, fragments);
criterion_main!(benches);
