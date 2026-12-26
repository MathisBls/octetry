//! Cost of each dissector alone and of the whole chain, at both levels.
//!
//! A dissector is isolated by registering it alone, directly on a link type.
#![allow(missing_docs, clippy::unwrap_used)]

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use octetry_core::{Detail, Dissection, Dissector, Engine, RegistryBuilder, ResourceLimits, Route};
use octetry_protocols::{
    arp::Arp, default_registry, ethernet::Ethernet, icmp::Icmp, icmpv6::Icmpv6, ipv4::Ipv4,
    ipv6::Ipv6, tcp::Tcp, udp::Udp, vlan::Vlan,
};
use octetry_testkit::{
    Ipv4Builder, arp, ethernet, icmp, ipv6, ipv6_with_checksum, packet, tcp, tcp_options, udp, vlan,
};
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
    let request = arp(1, ([2; 6], [1; 4]), ([0; 6], [2; 4]));
    let echo = icmp(true, 8, 0, [0; 4], &[0; 56]);
    let echo_v6 = icmp(false, 128, 0, [0; 4], &[0; 56]);
    let tag = vlan(100, 0x0800, &ip);
    let segment_v6 = tcp(53123, 443, 0x18, &tcp_options(), &[0; 512]);
    let hosts = ([1; 16], [2; 16]);
    let frame_v6 = ethernet(0x86DD, &ipv6_with_checksum(hosts, (6, &[]), (6, 16), segment_v6));
    let ip_v6 = ipv6(17, hosts.0, hosts.1, &datagram);
    let chain_v6 = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let chain = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let cases = [
        ("ethernet", alone(&Ethernet), &frame),
        ("ipv4", alone(&Ipv4), &ip),
        ("tcp", alone(&Tcp), &segment),
        ("udp", alone(&Udp), &datagram),
        ("vlan", alone(&Vlan), &tag),
        ("arp", alone(&Arp), &request),
        ("ipv6", alone(&Ipv6), &ip_v6),
        ("icmp", alone(&Icmp), &echo),
        ("icmpv6", alone(&Icmpv6), &echo_v6),
        ("chain", chain, &frame),
        ("chain_ipv6", chain_v6, &frame_v6),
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
