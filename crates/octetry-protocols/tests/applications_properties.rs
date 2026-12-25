//! Properties of the application protocols on any input. See `octetry_testkit::check`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{Dissector, Engine, RegistryBuilder, ResourceLimits, Route};
use octetry_protocols::{
    dhcp::Dhcp,
    dns::{Dns, Transport},
    http::Http,
    quic::Quic,
    register_all,
    tls::{Tls, client_hello_sni},
};
use octetry_testkit::{application_frames, check, client_hello, packet};
use proptest::{collection::vec, prelude::*, sample::Index};
use std::sync::LazyLock;

static FRAMES: LazyLock<Vec<Vec<u8>>> = LazyLock::new(application_frames);

/// Full registry, plus each dissector reachable directly through a link type.
fn engine(limits: ResourceLimits) -> Engine {
    static DIRECT: [&(dyn Dissector + Sync); 7] = [
        &Dns(Transport::Udp),
        &Dns(Transport::Tcp),
        &Dns(Transport::Multicast),
        &Dhcp,
        &Http,
        &Tls,
        &Quic,
    ];
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder).unwrap();
    for (dissector, link) in DIRECT.into_iter().zip(1000..) {
        builder.register(dissector, &[Route::LinkType(link)]).unwrap();
    }
    Engine::new(builder.build(), limits)
}

fn limits() -> impl Strategy<Value = ResourceLimits> {
    let tight = (0..6u8, 0..7u8, 0..80u16, 0..3u16).prop_map(
        |(max_layers, max_depth, max_fields, max_diagnostics)| ResourceLimits {
            max_layers,
            max_depth,
            max_fields,
            max_diagnostics,
        },
    );
    prop_oneof![3 => Just(ResourceLimits::default()), 1 => tight]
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
        link in 1000..1007u16,
        start in prop_oneof![
            Just(&b""[..]),
            Just(&b"GET / HTTP/1.1\r\n"[..]),
            Just(&b"HTTP/1.1 "[..]),
            Just(&[22, 3, 3, 0, 100, 1, 0, 0, 96][..]),
            Just(&[0xC0, 0, 0, 0, 1][..]),
            Just(&[0, 0, 0x81, 0x80, 0, 1, 0, 3, 0, 1, 0, 1][..]),
        ],
        data in vec(any::<u8>(), 0..200),
        lost in prop_oneof![Just(0u32), 0..100u32],
        limits in limits(),
    ) {
        let data = [start, &data].concat();
        let original_len = u32::try_from(data.len()).unwrap() + lost;
        check(&engine(limits), limits, packet(&data, original_len, link));
        client_hello_sni(&data);
    }

    #[test]
    fn corrupted_and_cut_frames(
        frame in any::<Index>(),
        patches in vec((any::<Index>(), any::<u8>()), 0..4),
        cut in any::<Index>(),
        // 0: whole, 1: cut by the capture, 2: really shorter.
        fate in 0..3u8,
        limits in limits(),
    ) {
        let mut data = FRAMES[frame.index(FRAMES.len())].clone();
        let mut original_len = u32::try_from(data.len()).unwrap();
        for (index, value) in patches {
            let index = index.index(data.len());
            data[index] = value;
        }
        if fate > 0 {
            data.truncate(cut.index(data.len()));
        }
        if fate == 2 {
            original_len = u32::try_from(data.len()).unwrap();
        }
        check(&engine(limits), limits, packet(&data, original_len, 1));
    }

    #[test]
    fn server_name_survives_the_round_trip(host in "[a-z0-9.-]{1,80}", tail in vec(any::<u8>(), 0..20)) {
        let stream = [client_hello(&host), tail].concat();
        prop_assert_eq!(client_hello_sni(&stream), Some(host.as_str()));
    }
}
