//! NTP, IGMP, LLDP and SSDP.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    Address, Detail, DiagnosticKind, Dissection, DissectionView, Dissector, Engine, FieldValue,
    RegistryBuilder, ResourceLimits, Route, Timestamp,
};
use octetry_protocols::{default_registry, igmp, lldp, ntp, register_all, ssdp};
use octetry_testkit::{
    Ipv4Builder, check, ethernet, igmp as group_message, lldp as neighbor, lldp_element,
    local_frames, ntp as time_message, packet, ssdp as discovery, udp,
};
use proptest::{collection::vec, prelude::*, sample::Index};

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
    ethernet(0x0800, &Ipv4Builder::new(2, HOST, PEER).build(payload))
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
fn ntp_answer() {
    // 1700000000.5, then the first second of the next era, 2036-02-07 06:28:16.
    let (now, next_era) = (0xE8FE_6F80_8000_0000, 1);
    let data = over_udp((123, 50000), &time_message(0x24, 1, *b"GPS\0", [now, 0, next_era, now]));
    with(&data, |view| {
        assert_eq!(
            fields(view),
            [
                "ntp.flags.li=0",
                "ntp.flags.vn=4",
                "ntp.flags.mode=4",
                "ntp.stratum=1",
                "ntp.ppoll=6",
                "ntp.precision=-20",
                "ntp.rootdelay=500000",
                "ntp.rootdispersion=250000",
                "ntp.refid=[47, 50, 53, 00]",
                "ntp.refid.code=GPS",
                "ntp.reftime=1700000000.500000000",
                "ntp.org=?",
                "ntp.rec=2085978496.000000000",
                "ntp.xmt=1700000000.500000000",
            ]
        );
        assert_eq!(info(view), "Version 4, Server, stratum 1");
        assert_eq!(kinds(view), []);
        assert_eq!(view.dissection().undissected(), None);
    });
}

#[test]
fn ntp_variants() {
    // The reference of a secondary server is not text, even if it looks like it.
    with(&over_udp((123, 123), &time_message(0x24, 2, *b"ABCD", [0; 4])), |view| {
        assert!(!fields(view).iter().any(|f| f.starts_with("ntp.refid.code")));
    });
    // Authentication after the header.
    let signed = [time_message(0x23, 0, [0; 4], [0; 4]), vec![7; 20]].concat();
    with(&over_udp((123, 123), &signed), |view| {
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 20);
        assert_eq!(kinds(view), []);
    });
    // Control message: only the first byte is known.
    with(&over_udp((123, 123), &[0x16, 2, 0, 1]), |view| {
        assert_eq!(fields(view), ["ntp.flags.li=0", "ntp.flags.vn=2", "ntp.flags.mode=6"]);
        assert_eq!(kinds(view), []);
    });
    // Neither the version nor the mode exists.
    for first in [0x00, 0x20, 0x3B] {
        with(&over_udp((123, 123), &[first; 48]), |view| assert_eq!(innermost(view), "udp"));
    }
    with(&over_udp((123, 123), &time_message(0x23, 0, [0; 4], [0; 4])[..20]), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 8, available: 4 }]);
        assert_eq!(fields(view).last().unwrap(), "ntp.reftime=?");
    });
}

#[test]
fn igmp_queries() {
    // Version 3, with codes above 128: 0x8A is (10 + 16) << 3, 0x9F is (15 + 16) << 4.
    let rest = [239, 1, 2, 3, 0x0A, 0x9F, 0, 2, 10, 0, 0, 1, 10, 0, 0, 2];
    with(&over_ip(&group_message(0x11, 0x8A, &rest)), |view| {
        let mut fields = fields(view);
        assert!(fields.remove(2).starts_with("igmp.checksum="));
        assert_eq!(
            fields,
            [
                "igmp.type=17",
                "igmp.max_resp=208",
                "igmp.checksum.status=1",
                "igmp.maddr=239.1.2.3",
                "igmp.s=true",
                "igmp.qrv=2",
                "igmp.qqic=496",
                "igmp.num_src=2",
                "igmp.saddr=10.0.0.1",
                "igmp.saddr=10.0.0.2",
            ]
        );
        assert_eq!(info(view), "Membership query, group 239.1.2.3");
        assert_eq!(kinds(view), []);
    });
    // Version 2: the code is not a floating-point number.
    with(&over_ip(&group_message(0x11, 0x8A, &[0; 4])), |view| {
        assert!(fields(view).contains(&"igmp.max_resp=138".to_owned()));
        assert_eq!(info(view), "Membership query, general");
    });
}

#[test]
fn igmp_reports() {
    let records = [
        &[0, 0, 0, 2][..],
        &[4, 1, 0, 0, 239, 1, 2, 3, 1, 2, 3, 4],
        &[5, 0, 0, 1, 239, 9, 9, 9, 10, 0, 0, 1],
    ];
    with(&over_ip(&group_message(0x22, 0, &records.concat())), |view| {
        assert_eq!(
            fields(view)[3..],
            [
                "igmp.num_grp_recs=2",
                "igmp.group_record",
                "igmp.record_type=4",
                "igmp.aux_data_len=1",
                "igmp.num_src=0",
                "igmp.maddr=239.1.2.3",
                "igmp.aux_data=[01, 02, 03, 04]",
                "igmp.group_record",
                "igmp.record_type=5",
                "igmp.aux_data_len=0",
                "igmp.num_src=1",
                "igmp.maddr=239.9.9.9",
                "igmp.saddr=10.0.0.1",
            ]
        );
        assert_eq!(info(view), "Version 3 membership report, 2 groups");
        assert_eq!(kinds(view), []);
        let record = view.find(&igmp::RECORD).nth(1).unwrap().range();
        assert_eq!(record.len(), 12);
    });
    // The number of records is a promise that the message does not keep.
    with(&over_ip(&group_message(0x22, 0, &[0, 0, 0xFF, 0xFF])), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 1, available: 0 }]);
    });
    // Unknown type, and wrong checksum.
    let mut data = over_ip(&group_message(0x99, 0, &[1, 2, 3, 4]));
    with(&data, |view| {
        assert_eq!((info(view).as_str(), kinds(view)), ("Type 0x99", vec![]));
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 4);
    });
    *data.last_mut().unwrap() ^= 1;
    with(&data, |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::InvalidChecksum { .. }]));
    });
}

#[test]
fn lldp_message() {
    // Ethernet padding is not part of the message.
    let data = ethernet(0x88CC, &[neighbor(120), vec![0; 9]].concat());
    with(&data, |view| {
        let fields = fields(view);
        let without_lengths: Vec<_> =
            fields.iter().filter(|f| !f.starts_with("lldp.tlv.len")).collect();
        assert_eq!(
            without_lengths,
            [
                "lldp.tlv.type=1",
                "lldp.chassis.subtype=4",
                "lldp.chassis.id.mac=02:00:00:00:00:09",
                "lldp.tlv.type=2",
                "lldp.port.subtype=5",
                "lldp.port.id=ge-0/0/7",
                "lldp.tlv.type=3",
                "lldp.time_to_live=120",
                "lldp.tlv.type=4",
                "lldp.port.desc=Room 12",
                "lldp.tlv.type=5",
                "lldp.tlv.system.name=switch-1",
                "lldp.tlv.type=6",
                "lldp.tlv.system.desc=Example OS 4.2",
                "lldp.tlv.type=7",
                "lldp.tlv.system_cap=20",
                "lldp.tlv.system_cap.bridge=true",
                "lldp.tlv.system_cap.wlan_access_pt=false",
                "lldp.tlv.system_cap.router=true",
                "lldp.tlv.system_cap.telephone=false",
                "lldp.tlv.enable_system_cap=4",
                "lldp.tlv.system_cap.bridge=true",
                "lldp.tlv.system_cap.wlan_access_pt=false",
                "lldp.tlv.system_cap.router=false",
                "lldp.tlv.system_cap.telephone=false",
                "lldp.tlv.type=8",
                "lldp.mgn.address.subtype=1",
                "lldp.mgn.addr.ip4=192.168.1.2",
                "lldp.mgn.interface.subtype=2",
                "lldp.mgn.interface.number=7",
                "lldp.tlv.type=127",
                "lldp.orgtlv.oui=[00, 12, 0f]",
                "lldp.orgtlv.subtype=1",
                "lldp.unknown_subtype=[03, 6c]",
                "lldp.tlv.type=0",
            ]
        );
        assert_eq!(info(view), "switch-1, port ge-0/0/7");
        assert_eq!(kinds(view), []);
        assert_eq!(view.dissection().undissected(), None);
    });
}

#[test]
fn lldp_errors() {
    let missing = "management address without address family";
    for (element, expected) in [
        (vec![0x0A, 9, b'a'], DiagnosticKind::UnexpectedEnd { needed: 9, available: 1 }),
        (lldp_element(8, &[0, 1]), DiagnosticKind::Malformed(missing)),
        (lldp_element(8, &[17, 2, 1]), DiagnosticKind::UnexpectedEnd { needed: 16, available: 1 }),
        (
            lldp_element(3, &[0, 1, 2]),
            DiagnosticKind::Anomaly("unused bytes at the end of a structure"),
        ),
    ] {
        with(&ethernet(0x88CC, &element), |view| {
            assert_eq!(kinds(view), [expected], "{element:?}");
        });
    }
}

#[test]
fn ssdp_messages() {
    let search = discovery(&["M-SEARCH * HTTP/1.1", "MX: 2", "ST:ssdp:all"]);
    with(&over_udp((50000, 1900), &search), |view| {
        assert_eq!(
            fields(view),
            [
                "ssdp.start_line=M-SEARCH * HTTP/1.1",
                "ssdp.method=M-SEARCH",
                "ssdp.header=MX: 2",
                "ssdp.header.name=MX",
                "ssdp.header.value=2",
                "ssdp.mx=2",
                "ssdp.header=ST:ssdp:all",
                "ssdp.header.name=ST",
                "ssdp.header.value=ssdp:all",
                "ssdp.st=ssdp:all",
            ]
        );
        assert_eq!((info(view).as_str(), kinds(view)), ("M-SEARCH ssdp:all", vec![]));
    });
    // An answer, without the empty line that should end it.
    with(&over_udp((1900, 50000), b"HTTP/1.1 200 OK\r\nST: a\r\n"), |view| {
        assert!(fields(view).contains(&"ssdp.response.code=200".to_owned()));
        assert_eq!((info(view).as_str(), kinds(view)), ("Answer a", vec![]));
    });
    with(&over_udp((1900, 50000), b"NOTIFY nothing\r\n\r\n"), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::MalformedField]);
    });
    with(&over_udp((1900, 50000), b"NOTIFY * HTTP/1.1\r\nNT: cut"), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 1, available: 0 }]);
    });
    with(&over_udp((1900, 50000), b"something else"), |view| assert_eq!(innermost(view), "udp"));
}

/// Full registry, plus each dissector reachable directly through a link type.
fn engine(limits: ResourceLimits) -> Engine {
    static DIRECT: [&(dyn Dissector + Sync); 4] =
        [&ntp::Ntp, &igmp::Igmp, &lldp::Lldp, &ssdp::Ssdp];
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
        link in 1000..1004u16,
        first in prop::sample::select(vec![0x11u8, 0x22, 0x23, 0x24, 0x02, 0x10]),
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
        let frames = local_frames();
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
