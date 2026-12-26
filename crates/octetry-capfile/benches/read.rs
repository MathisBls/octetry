//! Throughput of the readers, the index and random access, from memory.
#![allow(missing_docs, clippy::unwrap_used)]

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use octetry_capfile::{CaptureIndex, CaptureReader, PacketSource, PcapReader};
use octetry_testkit::{Pcap, Pcapng};
use std::{hint::black_box, io::Cursor};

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

fn pcapng(size: usize) -> Vec<u8> {
    let data = vec![0u8; size];
    let file = Pcapng::new(false).interface(1, 0, &[(9, &[9])]);
    (0..PACKETS).fold(file, |f, i| f.packet(0, i.into(), &data)).finish()
}

fn index(file: &[u8]) -> CaptureIndex {
    let mut reader = CaptureReader::new(file).unwrap();
    let mut index = CaptureIndex::default();
    while let Some(packet) = reader.next_packet().unwrap() {
        let metadata = packet.metadata;
        index.push(metadata, reader.location().unwrap());
    }
    index
}

fn read_pcapng(c: &mut Criterion) {
    let mut group = c.benchmark_group("pcapng_read");
    group.throughput(Throughput::Elements(PACKETS.into()));
    for size in [64usize, 1500] {
        let file = pcapng(size);
        group.bench_with_input(BenchmarkId::new("packets", size), &file, |b, file| {
            b.iter(|| {
                let mut reader = CaptureReader::new(file.as_slice()).unwrap();
                while let Some(packet) = reader.next_packet().unwrap() {
                    black_box(packet);
                }
            });
        });
        group.bench_with_input(BenchmarkId::new("index", size), &file, |b, file| {
            b.iter(|| index(file));
        });
        let index = index(&file);
        group.bench_with_input(BenchmarkId::new("random_access", size), &file, |b, file| {
            let mut source = PacketSource::new(Cursor::new(file));
            let mut buffer = Vec::new();
            b.iter(|| {
                for position in (0..index.len()).rev() {
                    black_box(source.read(&index, position, &mut buffer).unwrap());
                }
            });
        });
    }
    group.finish();
}

criterion_group!(benches, read, read_pcapng);
criterion_main!(benches);
