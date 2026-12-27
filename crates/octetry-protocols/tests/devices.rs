//! STUN, RTP, SIP, SMB, MQTT, SNMP, LLC and spanning tree.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    Address, Detail, DiagnosticKind, Dissection, DissectionView, Dissector, Engine, FieldValue,
    OpaqueReason, RegistryBuilder, ResourceLimits, Route, Timestamp,
};
use octetry_protocols::{
    default_registry, llc, mqtt, register_all, rtp, sip, smb, snmp, stp, stun,
};
use octetry_testkit as kit;
use octetry_testkit::{
    Ipv4Builder, ber, check, device_frames, ethernet, packet, sip_invite, snmp_item, tcp, udp,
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

fn over_udp(port: u16, payload: &[u8]) -> Vec<u8> {
    ethernet(0x0800, &Ipv4Builder::new(17, HOST, PEER).build(&udp(50000, port, payload)))
}

fn over_tcp(port: u16, payload: &[u8]) -> Vec<u8> {
    let segment = tcp(50000, port, 0x18, &[], payload);
    ethernet(0x0800, &Ipv4Builder::new(6, HOST, PEER).build(&segment))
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

/// Message of RFC 5769 section 2.2, on ports that say nothing.
#[test]
fn stun_published_example() {
    let message = b"\x01\x01\x00\x3c\x21\x12\xa4\x42\xb7\xe7\xa7\x01\xbc\x34\xd6\x86\xfa\x87\xdf\xae\
        \x80\x22\x00\x0btest vector \x00\x20\x00\x08\x00\x01\xa1\x47\xe1\x12\xa6\x43\
        \x00\x08\x00\x14\x2b\x91\xf5\x99\xfd\x9e\x90\xc3\x8c\x74\x89\xf9\x2a\xf9\xba\x53\xf0\x6b\xe7\xd7\
        \x80\x28\x00\x04\xc0\x7d\x4c\x96";
    with(&over_udp(41000, message), |view| {
        let fields = fields(view);
        assert_eq!(fields[..3], ["stun.type=257", "stun.type.class=2", "stun.type.method=1"]);
        for expected in
            ["stun.att.text=test vector", "stun.att.port=32853", "stun.att.ipv4=192.0.2.1"]
        {
            assert!(fields.contains(&expected.to_owned()), "{fields:?}");
        }
        assert_eq!(fields.iter().filter(|f| *f == "stun.attribute").count(), 4);
        assert_eq!(
            (info(view).as_str(), kinds(view)),
            ("Binding success 192.0.2.1 test vector", vec![])
        );
    });
}

#[test]
fn stun_variants() {
    let error = kit::stun(0x0113, &[(9, b"\0\0\x04\x01No")]);
    with(&over_udp(3478, &error), |view| {
        assert!(fields(view).contains(&"stun.att.error=401".to_owned()));
        assert_eq!(info(view), "Allocate error No");
    });
    let ipv6 = kit::stun(
        0x0101,
        &[(1, &[0, 2, 0, 80, 0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])],
    );
    with(&over_udp(3478, &ipv6), |view| {
        assert!(fields(view).contains(&"stun.att.ipv6=2001:db8::1".to_owned()));
    });
    // An attribute longer than the message.
    let mut long = kit::stun(1, &[(0x8022, b"game")]);
    long[23] = 200;
    with(&over_udp(3478, &long), |view| assert_eq!(kinds(view).len(), 1));
    // Without the fixed value, or with another length, it is not STUN.
    let mut other = kit::stun(1, &[]);
    other[4] = 0;
    for data in [other, [kit::stun(1, &[]), vec![0; 4]].concat()] {
        with(&over_udp(3478, &data), |view| assert_eq!(innermost(view), "udp"));
    }
}

#[test]
fn rtp_packets() {
    with(&over_udp(5004, &kit::rtp(0x88, 7, &[1, 2, 3])), |view| {
        assert_eq!(
            fields(view),
            [
                "rtp.version=2",
                "rtp.padding=false",
                "rtp.ext=false",
                "rtp.cc=0",
                "rtp.marker=true",
                "rtp.p_type=8",
                "rtp.seq=7",
                "rtp.timestamp=160",
                "rtp.ssrc=3405643777",
            ]
        );
        assert_eq!((info(view).as_str(), kinds(view)), ("Sound, G.711 A-law, seq=7", vec![]));
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 3);
    });
    let mut full = kit::rtp(96, 1, &[0, 0, 0, 9, 0xBE, 0xDE, 0, 1, 5, 6, 7, 8]);
    full[0] = 0x91;
    with(&over_udp(5004, &full), |view| {
        let fields = fields(view);
        assert!(fields.ends_with(&[
            "rtp.csrc=9".to_owned(),
            "rtp.ext.profile=48862".to_owned(),
            "rtp.ext.len=1".to_owned(),
            "rtp.ext.data=[05, 06, 07, 08]".to_owned(),
        ]));
        assert_eq!((info(view).as_str(), kinds(view)), ("Format 96, seq=1", vec![]));
    });
    // RTCP, then something else.
    for data in [vec![0x80, 200, 0, 1, 0, 0, 0, 1], vec![0x10; 12]] {
        with(&over_udp(5004, &data), |view| assert_eq!(innermost(view), "udp"));
    }
}

#[test]
fn sip_messages() {
    with(&over_udp(5060, sip_invite()), |view| {
        let fields = fields(view);
        for expected in [
            "sip.method=INVITE",
            "sip.r_uri=sip:bob@example.com",
            "sip.from=Alice <sip:alice@example.com>;tag=1928",
            "sip.to=Bob <sip:bob@example.com>",
            "sip.call_id=a84b4c76@192.0.2.1",
            "sip.cseq=314 INVITE",
            "sip.user_agent=phone 1.0",
            "sip.content_type=application/sdp",
        ] {
            assert!(fields.contains(&expected.to_owned()), "{expected}: {fields:?}");
        }
        assert_eq!((info(view).as_str(), kinds(view)), ("INVITE sip:bob@example.com", vec![]));
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 5);
    });
    with(&over_tcp(5060, b"SIP/2.0 486 Busy Here\r\n\r\n"), |view| {
        assert!(fields(view).contains(&"sip.status_code=486".to_owned()));
        assert_eq!((info(view).as_str(), kinds(view)), ("486 Busy Here", vec![]));
    });
    // The headers go on in the next segment.
    with(&over_tcp(5060, b"SIP/2.0 200 OK\r\nCSeq: 1 BY"), |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::ContinuesInStream { .. }]));
    });
    with(&over_udp(5060, b"SIP/2.0 2x0 OK\r\n\r\n"), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::MalformedField]);
    });
    for data in [&b"\r\n\r\n"[..], b"GET / HTTP/1.1\r\n\r\n", b"INVITE x HTTP/1.1\r\n\r\n"] {
        with(&over_udp(5060, data), |view| assert_eq!(innermost(view), "udp"));
    }
}

#[test]
fn smb_messages() {
    with(&over_tcp(445, &kit::smb(5, Some(0xC000_0022), &[9, 0])), |view| {
        assert_eq!(
            fields(view),
            [
                "smb2.length=66",
                "smb2.message",
                "smb2.protocol_id=254",
                "smb2.credit.charge=1",
                "smb2.nt_status=3221225506",
                "smb2.cmd=5",
                "smb2.credits=31",
                "smb2.flags=1",
                "smb2.flags.response=true",
                "smb2.flags.signature=false",
                "smb2.msg_id=9",
                "smb2.tid=5",
                "smb2.sesid=4386",
                "smb2.signature=[00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00, 00]",
                "smb2.data=[09, 00]",
            ]
        );
        assert_eq!((info(view).as_str(), kinds(view)), ("Create response, Access denied", vec![]));
    });
    // Two messages in one group, the first one completed to 72 bytes, then another group.
    let mut first = kit::smb(5, None, &[1; 8]).split_off(4);
    first[20] = 72;
    let second = kit::smb(6, None, &[2]).split_off(4);
    let data = [kit::smb_length(&[first, second].concat()), kit::smb(13, None, &[])].concat();
    with(&over_tcp(445, &data), |view| {
        let commands: Vec<_> =
            fields(view).into_iter().filter(|f| f.starts_with("smb2.cmd")).collect();
        assert_eq!(commands, ["smb2.cmd=5", "smb2.cmd=6", "smb2.cmd=13"]);
        assert_eq!((info(view).as_str(), kinds(view)), ("Create request", vec![]));
        assert_eq!(view.dissection().undissected(), None);
    });
    with(&over_tcp(445, &kit::smb_length(b"\xFDSMB0123456789")), |view| {
        assert_eq!(view.dissection().undissected().unwrap().reason, OpaqueReason::Encrypted);
        assert_eq!(info(view), "SMB 3, encrypted");
    });
}

#[test]
fn damaged_smb() {
    // The next message would start inside this header, or after the group.
    for next in [8, 200] {
        let mut data = kit::smb(5, None, &[0; 8]);
        data[24] = next;
        with(&over_tcp(445, &data), |view| {
            assert!(matches!(
                kinds(view)[..],
                [DiagnosticKind::LengthOutOfRange { min: 64, max: 72, .. }]
            ));
        });
    }
    // A group cut by the segment.
    let mut data = kit::smb(9, None, &[0; 8]);
    data[3] = 200;
    with(&over_tcp(445, &data), |view| {
        assert!(
            matches!(kinds(view)[..], [DiagnosticKind::ContinuesInStream { .. }]),
            "{:?}",
            kinds(view)
        );
    });
    with(&over_tcp(445, &[7; 80]), |view| assert_eq!(innermost(view), "tcp"));
}

#[test]
fn mqtt_messages() {
    let connect =
        kit::mqtt(0x10, &[b"\0\x04MQTT\x04\xC2\0\x3C", b"\0\x06sensor", b"\0\x01b\0\x01p"]);
    with(&over_tcp(1883, &connect), |view| {
        assert_eq!(
            fields(view),
            [
                "mqtt.message",
                "mqtt.msgtype=1",
                "mqtt.len=24",
                "mqtt.protoname=MQTT",
                "mqtt.ver=4",
                "mqtt.conflag.uname=true",
                "mqtt.conflag.passwd=true",
                "mqtt.kalive=60",
                "mqtt.clientid=sensor",
                "mqtt.msg=[00, 01, 62, 00, 01, 70]",
            ]
        );
        assert_eq!((info(view).as_str(), kinds(view)), ("Connect sensor", vec![]));
    });
    // Version 5: properties come before the name.
    let connect =
        kit::mqtt(0x10, &[b"\0\x04MQTT\x05\x02\0\x3C", &[5, 0x11, 0, 0, 0, 10], b"\0\x01a"]);
    with(&over_tcp(1883, &connect), |view| {
        assert_eq!((info(view).as_str(), kinds(view)), ("Connect a", vec![]));
    });
    let publish = [kit::mqtt(0x33, &[b"\0\x03a/b\0\x07on"]), kit::mqtt(0xC0, &[])].concat();
    with(&over_tcp(1883, &publish), |view| {
        assert_eq!(
            fields(view)[1..],
            [
                "mqtt.msgtype=3",
                "mqtt.qos=1",
                "mqtt.retain=true",
                "mqtt.len=9",
                "mqtt.topic=a/b",
                "mqtt.msgid=7",
                "mqtt.msg=[6f, 6e]",
                "mqtt.message",
                "mqtt.msgtype=12",
                "mqtt.len=0",
            ]
        );
        assert_eq!((info(view).as_str(), kinds(view)), ("Publish a/b", vec![]));
    });
    let subscribe = kit::mqtt(0x82, &[b"\0\x01\0\x01a\x01\0\x01b\x02"]);
    with(&over_tcp(1883, &subscribe), |view| {
        let topics: Vec<_> =
            fields(view).into_iter().filter(|f| f.starts_with("mqtt.topic")).collect();
        assert_eq!(
            (topics, kinds(view)),
            (vec!["mqtt.topic=a".into(), "mqtt.topic=b".into()], vec![])
        );
    });
    // A long value goes on in the next segment.
    with(&over_tcp(1883, b"\x30\xAC\x02\0\x01aXYZ"), |view| {
        assert!(fields(view).contains(&"mqtt.len=300".to_owned()));
        assert!(
            matches!(kinds(view)[..], [DiagnosticKind::ContinuesInStream { .. }]),
            "{:?}",
            kinds(view)
        );
    });
    // Middle of a value, forbidden flags, endless length, both delivery bits.
    for data in
        [&b"hello world"[..], b"\x81\x03\0\x01a", b"\x30\xFF\xFF\xFF\xFF\x01", b"\x36\x03\0\x01a"]
    {
        with(&over_tcp(1883, data), |view| assert_eq!(innermost(view), "tcp"));
    }
}

#[test]
fn snmp_messages() {
    let items = [
        snmp_item(5, &ber(4, &[b"switch-1"])),
        snmp_item(3, &ber(0x43, &[&[1, 0]])),
        snmp_item(7, &ber(2, &[&[0xFF, 0x38]])),
        snmp_item(4, &ber(4, &[&[0, 1]])),
        snmp_item(2, &ber(6, &[&[0x2B, 6, 1, 4, 1, 0x82, 0x37]])),
        snmp_item(6, &ber(0x40, &[&PEER])),
        snmp_item(1, &ber(5, &[])),
        snmp_item(1, &ber(0x46, &[&[0, 255, 255, 255, 255, 255, 255, 255, 255]])),
    ];
    let message = kit::snmp(0xA2, 0, &items);
    assert_eq!(message[1], 0x82, "covers a length on several bytes");
    with(&over_udp(161, &message), |view| {
        let fields = fields(view);
        assert_eq!(
            fields[..6],
            [
                "snmp.version=1",
                "snmp.community=public",
                "snmp.pdu=162",
                "snmp.request_id=4660",
                "snmp.error_status=0",
                "snmp.error_index=0",
            ]
        );
        let values: Vec<_> = fields[6..].iter().filter(|f| f.starts_with("snmp.value")).collect();
        assert_eq!(
            values,
            [
                "snmp.value.text=switch-1",
                "snmp.value.uint=256",
                "snmp.value.int=-200",
                "snmp.value.bytes=[00, 01]",
                "snmp.value.oid=1.3.6.1.4.1.311",
                "snmp.value.ipv4=192.0.2.1",
                "snmp.value.uint=18446744073709551615",
            ]
        );
        assert_eq!(fields.iter().filter(|f| *f == "snmp.item").count(), 8);
        assert_eq!((info(view).as_str(), kinds(view)), ("Response 1.3.6.1.2.1.1.5.0", vec![]));
    });
    let version3 = ber(0x30, &[&ber(2, &[&[3]]), &ber(0x30, &[b"header"])]);
    with(&over_udp(161, &version3), |view| {
        assert_eq!((info(view).as_str(), kinds(view)), ("Version 3", vec![]));
        assert_eq!(view.dissection().undissected().unwrap().reason, OpaqueReason::Unsupported);
    });
}

#[test]
fn damaged_snmp() {
    let item = |name: &[u8]| ber(0x30, &[&ber(6, &[name]), &ber(5, &[])]);
    // Empty, unfinished and oversized numbers of a name.
    for name in [&[][..], &[0x2B, 0x86], &[0x2B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 1]] {
        with(&over_udp(161, &kit::snmp(0xA0, 0, &[item(name)])), |view| {
            assert_eq!(kinds(view), [DiagnosticKind::MalformedField], "{name:?}");
        });
    }
    // A length without limit, then a wrong tag.
    for data in [&[0x30, 0x80, 2, 1, 1][..], &[0x30, 3, 4, 1, 1]] {
        with(&over_udp(161, data), |view| {
            assert_eq!(kinds(view), [DiagnosticKind::MalformedField])
        });
    }
}

#[test]
fn spanning_tree() {
    with(&kit::llc(0x42, &kit::stp(0, 1, 19)), |view| {
        let names: Vec<_> = view.layers().map(|l| l.protocol().spec().root.name).collect();
        assert_eq!(names, ["eth", "llc", "stp"]);
        assert_eq!(
            fields(view),
            [
                "stp.version=0",
                "stp.type=0",
                "stp.flags=1",
                "stp.flags.tc=true",
                "stp.root.prio=32769",
                "stp.root.hw=02:00:00:00:00:01",
                "stp.root.cost=19",
                "stp.bridge.prio=32769",
                "stp.bridge.hw=02:00:00:00:00:02",
                "stp.port=32772",
                "stp.msg_age=1000",
                "stp.max_age=20000",
                "stp.hello=2000",
                "stp.forward=15000",
            ]
        );
        assert_eq!(
            (info(view).as_str(), kinds(view)),
            ("Configuration, root 02:00:00:00:00:01", vec![])
        );
        assert_eq!(view.dissection().undissected(), None);
    });
    with(&kit::llc(0x42, &[0, 0, 0, 0x80]), |view| {
        assert_eq!((info(view).as_str(), kinds(view)), ("Topology change", vec![]));
    });
}

#[test]
fn llc_contents() {
    let inner = Ipv4Builder::new(17, HOST, PEER).build(&udp(1, 2, &[]));
    with(&kit::llc(0xAA, &[&[0, 0, 0, 8, 0][..], &inner].concat()), |view| {
        let names: Vec<_> = view.layers().map(|l| l.protocol().spec().root.name).collect();
        assert_eq!((names, kinds(view)), (vec!["eth", "llc", "ip", "udp"], vec![]));
    });
    with(&kit::llc(0xE0, &[1, 2]), |view| {
        let route = Route::LlcService(0xE0);
        assert_eq!(kinds(view), [DiagnosticKind::UnsupportedProtocol(route)]);
        assert_eq!(info(view), "NetWare");
    });
}

/// Full registry, plus each dissector reachable directly through a link type.
fn engine(limits: ResourceLimits) -> Engine {
    static DIRECT: [&(dyn Dissector + Sync); 8] = [
        &stun::Stun,
        &rtp::Rtp,
        &sip::Sip { in_stream: true },
        &smb::Smb,
        &mqtt::Mqtt,
        &snmp::Snmp,
        &llc::Llc,
        &stp::Stp,
    ];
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
        link in 1000..1008u16,
        first in prop::sample::select(vec![0u8, 1, 0x10, 0x30, 0x42, 0x80, 0x82, 0xAA]),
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
        let frames = device_frames();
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
