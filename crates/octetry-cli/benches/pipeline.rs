//! Reading and dissecting a capture from memory, without output.
#![allow(missing_docs, clippy::unwrap_used)]

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use octetry_capfile::PcapReader;
use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_protocols::default_registry;
use octetry_testkit::{Ipv4Builder, Pcap, ethernet, tcp};
use std::hint::black_box;

const PACKETS: u32 = 10_000;

fn pipeline(c: &mut Criterion) {
    let segment = tcp(53123, 443, 0x18, &[], &[0; 512]);
    let frame =
        ethernet(0x0800, &Ipv4Builder::new(6, [10, 0, 0, 1], [10, 0, 0, 2]).build(&segment));
    let file = (0..PACKETS)
        .fold(Pcap::new(false, false, 65535, 1), |f, i| f.packet(i, 0, &frame))
        .finish();
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut group = c.benchmark_group("read_and_dissect");
    for (level, detail) in [("fields", Detail::Fields), ("layers", Detail::Layers)] {
        for (unit, throughput) in [
            ("packets", Throughput::Elements(PACKETS.into())),
            ("bytes", Throughput::Bytes(file.len() as u64)),
        ] {
            group.throughput(throughput);
            group.bench_function(BenchmarkId::new(level, unit), |b| {
                let mut out = Dissection::default();
                b.iter(|| {
                    let mut reader = PcapReader::new(file.as_slice()).unwrap();
                    while let Some(packet) = reader.next_packet().unwrap() {
                        black_box(engine.dissect(packet, detail, &mut out).dissection());
                    }
                });
            });
        }
    }
    group.finish();
}

criterion_group!(benches, pipeline);
criterion_main!(benches);
