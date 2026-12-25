//! Properties that hold for any input. See `octetry_testkit::check`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{Dissector, Engine, RegistryBuilder, ResourceLimits, Route};
use octetry_protocols::{
    ah::Ah, arp::Arp, ethernet::Ethernet, icmp::Icmp, icmpv6::Icmpv6, ipv4::Ipv4, ipv6::Ipv6,
    ipv6_ext, register_all, tcp::Tcp, udp::Udp, vlan::Vlan,
};
use octetry_testkit::{
    Ipv4Builder, arp, check, ethernet, icmp, ipv6, ndp_prefix, packet, sll, sll2, tcp, udp, vlan,
};
use proptest::{collection::vec, prelude::*};

/// Full registry, plus each dissector reachable directly through a link type.
fn engine(limits: ResourceLimits) -> Engine {
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder).unwrap();
    let direct: [&'static dyn Dissector; 14] = [
        &Ethernet,
        &Ipv4,
        &Tcp,
        &Udp,
        &Vlan,
        &Arp,
        &Ipv6,
        &Icmp,
        &Icmpv6,
        &Ah,
        &ipv6_ext::HOP_BY_HOP,
        &ipv6_ext::DESTINATION,
        &ipv6_ext::Routing,
        &ipv6_ext::Fragment,
    ];
    for (dissector, link) in direct.into_iter().zip(1000..) {
        builder.register(dissector, &[Route::LinkType(link)]).unwrap();
    }
    Engine::new(builder.build(), limits)
}

fn limits() -> impl Strategy<Value = ResourceLimits> {
    let tight = (0..5u8, 0..4u8, 0..50u16, 0..3u16).prop_map(
        |(max_layers, max_depth, max_fields, max_diagnostics)| ResourceLimits {
            max_layers,
            max_depth,
            max_fields,
            max_diagnostics,
        },
    );
    prop_oneof![3 => Just(ResourceLimits::default()), 1 => tight]
}

/// Plausible frames, which reach deeper than random bytes.
fn frames() -> impl Strategy<Value = Vec<u8>> {
    let payload = vec(any::<u8>(), 0..60);
    (any::<bool>(), 0..11usize, any::<u16>(), 0..11usize, payload).prop_map(
        |(is_tcp, ip_words, fragment, tcp_words, payload)| {
            let (protocol, transport) = if is_tcp {
                (6, tcp(1, 2, 0x1FF, &vec![1; tcp_words * 4], &payload))
            } else {
                (17, udp(1, 2, &payload))
            };
            let mut ip = Ipv4Builder::new(protocol, [1; 4], [2; 4]);
            // One frame in two is unfragmented.
            ip.fragment = if fragment & 1 == 0 { 0 } else { fragment };
            ip.options = vec![1; ip_words * 4];
            ethernet(0x0800, &ip.build(&transport))
        },
    )
}

/// IPv6 extension header with a consistent length, as (protocol, bytes after the first).
fn extension() -> impl Strategy<Value = (u8, Vec<u8>)> {
    let protocol = prop_oneof![Just(0u8), Just(43), Just(44), Just(51), Just(60)];
    (protocol, 0..5usize, vec(any::<u8>(), 48)).prop_map(|(protocol, units, data)| {
        let (field, len) = match protocol {
            44 => (0, 8),
            // The length of AH is in words, minus two.
            51 => (units * 2 + 1, units * 8 + 12),
            _ => (units, units * 8 + 8),
        };
        let mut header = vec![u8::try_from(field).unwrap()];
        header.extend(&data[..len - 2]);
        (protocol, header)
    })
}

/// Frames of the other protocols, as (link type, bytes).
fn network_frames() -> impl Strategy<Value = (u16, Vec<u8>)> {
    let options = vec(any::<u8>(), 0..11).prop_map(|words| words.repeat(4));
    let data = vec(any::<u8>(), 0..80);
    let kinds = (0..5usize, any::<u8>(), 0..6u8);
    (kinds, options, data, vec(extension(), 0..5), 0..7usize).prop_map(
        |((shape, kind, code), options, data, extensions, link)| {
            let neighbor = [&[0; 16][..], &ndp_prefix(), &data].concat();
            let original = Ipv4Builder::new(17, [1; 4], [2; 4]).build(&data);
            let (protocol, payload) = match shape {
                0 => (6, tcp(1, 2, 2, &options, &data)),
                1 => (1, icmp(true, kind % 16, code, [1, 2, 3, 4], &original)),
                2 => (58, icmp(false, kind % 5, code, [0; 4], &ipv6(17, [1; 16], [2; 16], &data))),
                3 => (58, icmp(false, 128 + kind % 16, code, [0; 4], &neighbor)),
                _ => (17, udp(1, 2, &data)),
            };
            let mut v4 = Ipv4Builder::new(protocol, [1; 4], [2; 4]);
            v4.options = options;
            let v4 = v4.build(&payload);
            let (first, payload) =
                extensions.iter().rev().fold((protocol, payload), |(next, rest), (this, bytes)| {
                    (*this, [&[next][..], bytes, &rest].concat())
                });
            let v6 = ipv6(first, [1; 16], [2; 16], &payload);
            let hosts = (([2; 6], [1; 4]), ([3; 6], [2; 4]));
            match link {
                0 => (1, ethernet(0x8100, &vlan(7, 0x0800, &v4))),
                1 => (1, ethernet(0x86DD, &v6)),
                2 => (1, ethernet(0x0806, &arp(kind % 10, hosts.0, hosts.1))),
                3 => (101, if shape == 1 { v4 } else { v6 }),
                4 => (0, [&[24, 0, 0, 0][..], &v6].concat()),
                5 => (113, sll(0x0800, &v4)),
                _ => (276, sll2(0x86DD, &v6)),
            }
        },
    )
}

/// At least 4000 cases; `PROPTEST_CASES` raises the count.
fn config() -> ProptestConfig {
    let default = ProptestConfig::default();
    ProptestConfig { cases: default.cases.max(4000), ..default }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn random_bytes(
        link in prop_oneof![
            Just(1u16),
            prop::sample::select(vec![0u16, 101, 108, 113, 228, 229, 276]),
            1000..1014u16,
            any::<u16>(),
        ],
        data in vec(any::<u8>(), 0..200),
        original_len in prop_oneof![0..300u32, any::<u32>()],
        limits in limits(),
    ) {
        check(&engine(limits), limits, packet(&data, original_len, link));
    }

    #[test]
    fn corrupted_and_cut_frames(
        (link, mut data) in prop_oneof![frames().prop_map(|data| (1, data)), network_frames()],
        patches in vec((any::<prop::sample::Index>(), any::<u8>()), 0..4),
        cut in any::<prop::sample::Index>(),
        is_cut in any::<bool>(),
        limits in limits(),
    ) {
        let original_len = u32::try_from(data.len()).unwrap();
        for (index, value) in patches {
            let index = index.index(data.len());
            data[index] = value;
        }
        if is_cut {
            data.truncate(cut.index(data.len()));
        }
        check(&engine(limits), limits, packet(&data, original_len, link));
    }
}
