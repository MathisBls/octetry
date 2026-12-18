//! Cost of each dissector alone and of the whole chain, at both levels.
//!
//! A dissector is isolated by registering it alone, directly on a link type.
#![allow(missing_docs, clippy::unwrap_used)]

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use octetry_core::{Detail, Dissection, Dissector, Engine, RegistryBuilder, ResourceLimits, Route};
use octetry_protocols::{default_registry, ethernet::Ethernet, ipv4::Ipv4, tcp::Tcp, udp::Udp};
use octetry_testkit::{Ipv4Builder, ethernet, packet, tcp, udp};
use std::hint::black_box;

fn alone(dissector: &'static dyn Dissector) -> Engine {
    let mut builder = RegistryBuilder::default();
    builder.register(dissector, &[Route::LinkType(1)]).unwrap();
    Engine::new(builder.build(), ResourceLimits::default())
}

fn dissect(c: &mut Criterion) {
    let segment = tcp(53123, 443, 0x18, &[], &[0; 512]);
    let datagram = udp(53122, 53, &[0; 64]);
    let ip = Ipv4Builder::new(6, [10, 0, 0, 1], [10, 0, 0, 2]).build(&segment);
    let frame = ethernet(0x0800, &ip);
    let chain = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let cases = [
        ("ethernet", alone(&Ethernet), &frame),
        ("ipv4", alone(&Ipv4), &ip),
        ("tcp", alone(&Tcp), &segment),
        ("udp", alone(&Udp), &datagram),
        ("chain", chain, &frame),
    ];
    for (level, detail) in [("fields", Detail::Fields), ("layers", Detail::Layers)] {
        let mut group = c.benchmark_group(level);
        group.throughput(Throughput::Elements(1));
        for (name, engine, data) in &cases {
            let packet = packet(data, u32::try_from(data.len()).unwrap(), 1);
            let mut out = Dissection::default();
            group.bench_function(*name, |b| {
                b.iter(|| {
                    black_box(engine.dissect(black_box(packet), detail, &mut out).dissection());
                });
            });
        }
        group.finish();
    }
}

criterion_group!(benches, dissect);
criterion_main!(benches);
