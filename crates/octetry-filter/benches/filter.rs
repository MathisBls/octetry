//! Cost of evaluating a filter on a dissected TCP packet, and of compiling it.
#![allow(missing_docs, clippy::unwrap_used)]

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_filter::Filter;
use octetry_protocols::default_registry;
use octetry_testkit::{Ipv4Builder, ethernet, packet, tcp};
use std::hint::black_box;

const FILTERS: [(&str, &str); 7] = [
    ("protocol", "tcp"),
    ("port", "tcp.port == 443"),
    ("absent_field", "udp.port == 443"),
    ("subnet", "ip.addr == 10.0.0.0/8"),
    ("name", "ip.proto == TCP"),
    ("any_address", "10.0.0.9"),
    (
        "combined",
        "ip.src == 10.0.0.0/8 and tcp.port in {80, 443, 8000..8100} and not tcp.flags.reset == 1",
    ),
];

fn filter(c: &mut Criterion) {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let segment = tcp(53123, 443, 0x18, &[], &[0; 512]);
    let frame =
        ethernet(0x0800, &Ipv4Builder::new(6, [10, 0, 0, 1], [10, 0, 0, 2]).build(&segment));
    let packet = packet(&frame, u32::try_from(frame.len()).unwrap(), 1);

    let mut group = c.benchmark_group("matches");
    group.throughput(Throughput::Elements(1));
    let mut out = Dissection::default();
    group.bench_function("dissection_alone", |b| {
        b.iter(|| {
            black_box(engine.dissect(black_box(packet), Detail::Fields, &mut out).dissection());
        });
    });
    let view = engine.dissect(packet, Detail::Fields, &mut out);
    for (name, source) in FILTERS {
        let filter = Filter::compile(source, engine.registry()).unwrap();
        group.bench_function(name, |b| {
            b.iter(|| black_box(&filter).matches(black_box(&packet), black_box(view)));
        });
    }
    group.finish();

    let mut group = c.benchmark_group("compile");
    for (name, source) in FILTERS {
        group.bench_function(name, |b| {
            b.iter(|| Filter::compile(black_box(source), engine.registry()).unwrap());
        });
    }
    group.finish();
}

criterion_group!(benches, filter);
criterion_main!(benches);
