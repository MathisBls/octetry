//! Properties that hold for any input. See `octetry_testkit::check`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{Dissector, Engine, RegistryBuilder, ResourceLimits, Route};
use octetry_protocols::{ethernet::Ethernet, ipv4::Ipv4, register_all, tcp::Tcp, udp::Udp};
use octetry_testkit::{Ipv4Builder, check, ethernet, packet, tcp, udp};
use proptest::{collection::vec, prelude::*};

/// Full registry, plus each dissector reachable directly through a link type.
fn engine(limits: ResourceLimits) -> Engine {
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder).unwrap();
    let direct: [&'static dyn Dissector; 4] = [&Ethernet, &Ipv4, &Tcp, &Udp];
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

/// At least 2000 cases; `PROPTEST_CASES` raises the count.
fn config() -> ProptestConfig {
    let default = ProptestConfig::default();
    ProptestConfig { cases: default.cases.max(2000), ..default }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn random_bytes(
        link in prop_oneof![Just(1u16), 1000..1004u16, any::<u16>()],
        data in vec(any::<u8>(), 0..200),
        original_len in prop_oneof![0..300u32, any::<u32>()],
        limits in limits(),
    ) {
        check(&engine(limits), limits, packet(&data, original_len, link));
    }

    #[test]
    fn corrupted_and_cut_frames(
        mut data in frames(),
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
        check(&engine(limits), limits, packet(&data, original_len, 1));
    }
}
