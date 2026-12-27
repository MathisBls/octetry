//! WireGuard, VXLAN and GRE.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    Address, Detail, DiagnosticKind, Dissection, DissectionView, Dissector, Engine, FieldValue,
    OpaqueReason, RegistryBuilder, ResourceLimits, Route, Timestamp,
};
use octetry_protocols::{default_registry, gre, register_all, vxlan, wireguard};
use octetry_testkit::{
    Ipv4Builder, check, ethernet, gre as tunnel, packet, tcp, tunnel_frames, udp,
    vxlan as virtual_frame, wireguard as message,
};
use proptest::{collection::vec, prelude::*, sample::Index};
use std::ptr;

const HOST: [u8; 4] = [192, 168, 1, 10];
const PEER: [u8; 4] = [192, 0, 2, 1];

fn with<R>(data: &[u8], test: impl FnOnce(DissectionView<'_>) -> R) -> R {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let packet = packet(data, u32::try_from(data.len()).unwrap(), 1);
    test(engine.dissect(packet, Detail::Fields, &mut out))
}

fn over_udp(ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    ethernet(0x0800, &Ipv4Builder::new(17, HOST, PEER).build(&udp(ports.0, ports.1, payload)))
}

fn over_ip(payload: &[u8]) -> Vec<u8> {
    ethernet(0x0800, &Ipv4Builder::new(47, HOST, PEER).build(payload))
}

fn kinds(view: DissectionView<'_>) -> Vec<DiagnosticKind> {
    view.dissection().diagnostics().iter().map(|d| d.kind).collect()
}

fn innermost(view: DissectionView<'_>) -> &'static str {
    view.layers().next_back().unwrap().protocol().spec().root.name
}

fn info(view: DissectionView<'_>) -> String {
    let mut text = String::new();
    view.layers().next_back().unwrap().write_info(&mut text).unwrap();
    text
}

/// Fields of the last layer, as `name=value`.
fn fields(view: DissectionView<'_>) -> Vec<String> {
    let root = view.layers().next_back().unwrap().root().unwrap();
    let value = |value| match value {
        FieldValue::None => String::new(),
        FieldValue::Unavailable => "=?".to_owned(),
        FieldValue::Unsigned(v) => format!("={v}"),
        FieldValue::Signed(v) => format!("={v}"),
        FieldValue::Bool(v) => format!("={v}"),
        FieldValue::Mac(v) => format!("={}", Address::Mac(v)),
        FieldValue::Ipv4(v) => format!("={v}"),
        FieldValue::Ipv6(v) => format!("={v}"),
        FieldValue::Bytes(v) => format!("={v:02x?}"),
        FieldValue::Str(v) => format!("={v}"),
        FieldValue::Timestamp(Timestamp { secs, nanos }) => format!("={secs}.{nanos:09}"),
        other => panic!("unexpected {other:?}"),
    };
    root.descendants().map(|f| format!("{}{}", f.spec().name, value(f.value()))).collect()
}

#[test]
fn wireguard_messages() {
    let port = (40000, 51820);
    with(&over_udp(port, &message(2, 92)), |view| {
        let fields = fields(view);
        // The lowest byte comes first.
        assert_eq!(fields[..3], ["wg.type=2", "wg.sender=67305985", "wg.receiver=134678021"]);
        let names: Vec<_> = fields[3..].iter().map(|f| f.split('=').next().unwrap()).collect();
        assert_eq!(names, ["wg.ephemeral", "wg.encrypted_empty", "wg.mac1", "wg.mac2"]);
        assert_eq!((info(view).as_str(), kinds(view)), ("Handshake response", vec![]));
        assert_eq!(view.dissection().undissected(), None);
    });
    for (kind, len, last) in [(1, 148, &wireguard::MAC2), (3, 64, &wireguard::ENCRYPTED_COOKIE)] {
        with(&over_udp(port, &message(kind, len)), |view| {
            let end = view.find(last).next().unwrap().range().end();
            assert_eq!(usize::try_from(end).unwrap(), 14 + 20 + 8 + len);
            assert_eq!(kinds(view), []);
        });
    }
    with(&over_udp(port, &message(4, 48)), |view| {
        assert_eq!(
            fields(view),
            [
                "wg.type=4",
                "wg.receiver=67305985",
                "wg.counter=867798387104613893",
                "wg.keepalive=false",
            ]
        );
        assert_eq!(info(view), "Data, counter 867798387104613893");
        let rest = view.dissection().undissected().unwrap();
        assert_eq!((rest.reason, rest.range.len()), (OpaqueReason::Encrypted, 32));
    });
    with(&over_udp(port, &message(4, 32)), |view| {
        assert!(fields(view).contains(&"wg.keepalive=true".to_owned()));
    });
    // Wrong size, unknown type, reserved byte in use.
    let mut reserved = message(4, 48);
    reserved[2] = 1;
    for other in [message(1, 147), message(2, 93), message(5, 64), message(4, 31), reserved] {
        with(&over_udp(port, &other), |view| assert_eq!(innermost(view), "udp"));
    }
}

#[test]
fn vxlan_frame() {
    let frame = ethernet(0x0806, &[]);
    let data = over_udp((50000, 4789), &virtual_frame(0x01_0203, &frame));
    with(&data, |view| {
        let names: Vec<_> = view.layers().map(|l| l.protocol().spec().root.name).collect();
        assert_eq!(names, ["eth", "ip", "udp", "vxlan", "eth", "arp"]);
        let layer = view.layers().nth(3).unwrap();
        assert_eq!(layer.get(&vxlan::NETWORK), Some(FieldValue::Unsigned(0x01_0203)));
        assert_eq!(layer.get(&vxlan::HAS_ID), Some(FieldValue::Bool(true)));
        let mut text = String::new();
        layer.write_info(&mut text).unwrap();
        assert_eq!(text, "Network 66051");
    });
    with(&over_udp((50000, 4789), &virtual_frame(7, &[])), |view| {
        assert_eq!((innermost(view), kinds(view)), ("vxlan", vec![]));
    });
    with(&over_udp((50000, 4789), &[0; 60]), |view| assert_eq!(innermost(view), "udp"));
}

#[test]
fn gre_headers() {
    let inner = Ipv4Builder::new(6, PEER, HOST).build(&tcp(1, 2, 2, &[], &[]));
    let names = |view: DissectionView<'_>| -> Vec<_> {
        view.layers().skip(2).map(|l| l.protocol().spec().root.name).collect()
    };
    with(&over_ip(&tunnel(0x0800, false, &inner)), |view| {
        assert_eq!((names(view), kinds(view)), (vec!["gre", "ip", "tcp"], vec![]));
    });
    let frame = ethernet(0x0800, &inner);
    let mut data = over_ip(&tunnel(0x6558, true, &frame));
    with(&data, |view| {
        assert_eq!((names(view), kinds(view)), (vec!["gre", "eth", "ip", "tcp"], vec![]));
        let layer = view.layers().nth(2).unwrap();
        let value = |field| layer.root().unwrap().descendants().find(|f| ptr::eq(f.spec(), field));
        assert_eq!(value(&gre::CHECKSUM_STATUS).unwrap().value(), FieldValue::Unsigned(1));
        assert_eq!(layer.get(&gre::KEY), Some(FieldValue::Unsigned(0x1234)));
        assert_eq!(layer.get(&gre::SEQUENCE), Some(FieldValue::Unsigned(5)));
        let mut text = String::new();
        layer.write_info(&mut text).unwrap();
        assert_eq!(text, "Carries Ethernet");
    });
    // Reserved bytes of the header: only the checksum covers them.
    data[14 + 20 + 7] ^= 1;
    with(&data, |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::InvalidChecksum { .. }]));
    });
}

#[test]
fn gre_variants() {
    // PPTP: an acknowledgment alone.
    let packet = [0x20, 0x81, 0x88, 0x0B, 0, 0, 0, 9, 0, 0, 0, 77];
    with(&over_ip(&packet), |view| {
        assert_eq!(
            fields(view),
            [
                "gre.flags_and_version=8321",
                "gre.flags.checksum=false",
                "gre.flags.routing=false",
                "gre.flags.key=true",
                "gre.flags.sequence_number=false",
                "gre.flags.ack=true",
                "gre.flags.version=1",
                "gre.proto=34827",
                "gre.key.payload_length=0",
                "gre.key.call_id=9",
                "gre.ack_number=77",
            ]
        );
        assert_eq!((info(view).as_str(), kinds(view)), ("Carries PPP", vec![]));
    });
    with(&over_ip(&[0, 2, 8, 0]), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::InvalidVersion { found: 2 }]);
    });
    // Source routing is not decoded: nothing after it can be located.
    with(&over_ip(&[0x40, 0, 8, 0, 1, 2, 3, 4]), |view| {
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 4);
        assert_eq!(innermost(view), "gre");
    });
    with(&over_ip(&[0x20, 0, 8, 0, 1]), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 4, available: 1 }]);
    });
}

/// Full registry, plus each dissector reachable directly through a link type.
fn engine(limits: ResourceLimits) -> Engine {
    static DIRECT: [&(dyn Dissector + Sync); 3] = [&wireguard::WireGuard, &vxlan::Vxlan, &gre::Gre];
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder).unwrap();
    for (dissector, link) in DIRECT.into_iter().zip(1000..) {
        builder.register(dissector, &[Route::LinkType(link)]).unwrap();
    }
    Engine::new(builder.build(), limits)
}

fn limits() -> impl Strategy<Value = ResourceLimits> {
    let tight = (0..6u8, 0..5u8, 0..60u16, 0..3u16).prop_map(
        |(max_layers, max_depth, max_fields, max_diagnostics)| ResourceLimits {
            max_layers,
            max_depth,
            max_fields,
            max_diagnostics,
        },
    );
    prop_oneof![3 => Just(ResourceLimits::default()), 1 => tight]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4000, ..ProptestConfig::default() })]

    #[test]
    fn random_bytes(
        link in 1000..1003u16,
        first in prop::sample::select(vec![1u8, 2, 3, 4, 8, 0x20, 0xB0]),
        data in vec(any::<u8>(), 0..200),
        original_len in prop_oneof![0..300u32, any::<u32>()],
        limits in limits(),
    ) {
        check(&engine(limits), limits, packet(&data, original_len, link));
        let data = [vec![first], data].concat();
        check(&engine(limits), limits, packet(&data, original_len, link));
    }

    #[test]
    fn damaged_frames(
        frame in any::<Index>(),
        patches in vec((any::<Index>(), any::<u8>()), 0..5),
        cut in prop::option::of(any::<Index>()),
        limits in limits(),
    ) {
        let frames = tunnel_frames();
        let mut data = frames[frame.index(frames.len())].clone();
        let original_len = u32::try_from(data.len()).unwrap();
        for (index, value) in patches {
            let index = index.index(data.len());
            data[index] = value;
        }
        if let Some(cut) = cut {
            data.truncate(cut.index(data.len()));
        }
        check(&engine(limits), limits, packet(&data, original_len, 1));
    }
}
