//! Throughput of the pcap reader, from memory.
#![allow(missing_docs, clippy::unwrap_used)]

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use octetry_capfile::PcapReader;
use octetry_testkit::Pcap;
use std::hint::black_box;

const PACKETS: u32 = 10_000;

fn read(c: &mut Criterion) {
    let mut group = c.benchmark_group("pcap_read");
    for size in [64usize, 1500] {
        let data = vec![0u8; size];
        let file =
            (0..PACKETS).fold(Pcap::new(false, false, 65535, 1), |f, i| f.packet(i, 0, &data));
        let file = file.finish();
        for (unit, throughput) in [
            ("packets", Throughput::Elements(PACKETS.into())),
            ("bytes", Throughput::Bytes(file.len() as u64)),
        ] {
            group.throughput(throughput);
            group.bench_with_input(BenchmarkId::new(unit, size), &file, |b, file| {
                b.iter(|| {
                    let mut reader = PcapReader::new(file.as_slice()).unwrap();
                    while let Some(packet) = reader.next_packet().unwrap() {
                        black_box(packet);
                    }
                });
            });
        }
    }
    group.finish();
}

criterion_group!(benches, read);
criterion_main!(benches);
