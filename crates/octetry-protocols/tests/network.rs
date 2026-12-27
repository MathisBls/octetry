//! VLAN, ARP, IPv6, ICMP, ICMPv6, options, link types and transport checksums.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    Address, Detail, DiagnosticKind, Dissection, DissectionView, Engine, FieldSpec, FieldValue,
    OpaqueReason, PacketStatus, ResourceLimits, Route, Severity,
};
use octetry_protocols::{default_registry, icmp, icmpv6, ipv4, ipv6_ext, tcp, udp};
use octetry_testkit::{
    Ipv4Builder, arp, ethernet as frame, fixtures, icmp as message, ipv6, ipv6_with_checksum,
    packet, sll, sll2, tcp as segment, udp as datagram, vlan,
};

const A: [u8; 16] = [0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const B: [u8; 16] = [0x20, 1, 0xD, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
const INVALID: Option<FieldValue<'_>> = Some(FieldValue::Unsigned(0));
const VALID: Option<FieldValue<'_>> = Some(FieldValue::Unsigned(1));
const UNVERIFIED: Option<FieldValue<'_>> = Some(FieldValue::Unsigned(2));

fn on_link<R>(link: u16, data: &[u8], len: usize, test: impl FnOnce(DissectionView<'_>) -> R) -> R {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let packet = packet(data, u32::try_from(len).unwrap(), link);
    test(engine.dissect(packet, Detail::Fields, &mut out))
}

fn with<R>(data: &[u8], test: impl FnOnce(DissectionView<'_>) -> R) -> R {
    on_link(1, data, data.len(), test)
}

fn field<'a>(view: DissectionView<'a>, spec: &'static FieldSpec) -> Option<FieldValue<'a>> {
    view.find(spec).next().map(|f| f.value())
}

fn kinds(view: DissectionView<'_>) -> Vec<DiagnosticKind> {
    view.dissection().diagnostics().iter().map(|d| d.kind).collect()
}

fn protocols(view: DissectionView<'_>) -> Vec<&'static str> {
    view.layers().map(|l| l.protocol().spec().root.name).collect()
}

fn info(view: DissectionView<'_>) -> String {
    let mut text = String::new();
    view.layers().next_back().unwrap().write_info(&mut text).unwrap();
    text
}

fn out_of_range(what: &'static str, declared: u32, min: u32, max: u32) -> DiagnosticKind {
    DiagnosticKind::LengthOutOfRange { what, declared, min, max }
}

/// Every field of the layers after the first `skip`, as `name=value start..end`.
fn tree(view: DissectionView<'_>, skip: usize) -> Vec<String> {
    let mut lines = Vec::new();
    for root in view.layers().skip(skip).map(|l| l.root().unwrap()) {
        for field in std::iter::once(root).chain(root.descendants()) {
            let value = match field.value() {
                FieldValue::None => String::new(),
                FieldValue::Unsigned(v) => format!("={v}"),
                FieldValue::Bool(v) => format!("={v}"),
                FieldValue::Mac(v) => format!("={}", Address::Mac(v)),
                FieldValue::Ipv4(v) => format!("={v}"),
                FieldValue::Ipv6(v) => format!("={v}"),
                FieldValue::Bytes(v) => format!("=[{}]", v.len()),
                other => panic!("unexpected {other:?}"),
            };
            let range = field.range();
            lines.push(format!("{}{value} {}..{}", field.spec().name, range.start(), range.end()));
        }
    }
    lines
}

fn v4(protocol: u8) -> Ipv4Builder {
    Ipv4Builder::new(protocol, [10, 0, 0, 1], [10, 0, 0, 2])
}

fn v6_frame(protocol: u8, offset: usize, payload: Vec<u8>) -> Vec<u8> {
    frame(0x86DD, &ipv6_with_checksum((A, B), (protocol, &[]), (protocol, offset), payload))
}

#[test]
fn stacked_tags_then_arp_have_exact_values_and_ranges() {
    #[rustfmt::skip]
    let data = [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 2, 0, 0, 0, 0, 1, 0x88, 0xA8, // Ethernet
        0x00, 0xC8, 0x81, 0x00, // 802.1ad, ID 200
        0xB0, 0x64, 0x08, 0x06, // 802.1Q, priority 5, drop eligible, ID 100
        0, 1, 8, 0, 6, 4, 0, 1, // ARP request
        2, 0, 0, 0, 0, 1, 192, 168, 1, 10, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1,
        0, 0, 0, 0, // padding
    ];
    with(&data, |view| {
        let expected = [
            "vlan 14..18",
            "vlan.priority=0 14..15",
            "vlan.dei=false 14..15",
            "vlan.id=200 14..16",
            "vlan.etype=33024 16..18",
            "vlan 18..22",
            "vlan.priority=5 18..19",
            "vlan.dei=true 18..19",
            "vlan.id=100 18..20",
            "vlan.etype=2054 20..22",
            "arp 22..50",
            "arp.hw.type=1 22..24",
            "arp.proto.type=2048 24..26",
            "arp.hw.size=6 26..27",
            "arp.proto.size=4 27..28",
            "arp.opcode=1 28..30",
            "arp.src.hw_mac=02:00:00:00:00:01 30..36",
            "arp.src.proto_ipv4=192.168.1.10 36..40",
            "arp.dst.hw_mac=00:00:00:00:00:00 40..46",
            "arp.dst.proto_ipv4=192.168.1.1 46..50",
        ];
        assert_eq!(tree(view, 1), expected);
        assert_eq!(info(view), "Who has 192.168.1.1? Tell 192.168.1.10");
        assert_eq!(kinds(view), []);
        assert_eq!(view.dissection().undissected(), None);
    });
}

#[test]
fn vlan_limits() {
    // Reserved ID, then a tagged 802.3 frame.
    with(&frame(0x8100, &vlan(0x0FFF, 6, &[1; 46])), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::Anomaly("VLAN ID 4095 is reserved")]);
        let mut text = String::new();
        view.layers().nth(1).unwrap().write_info(&mut text).unwrap();
        assert_eq!(text, "VLAN 4095 IEEE 802.3 length 6");
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 3);
    });
    // The layer limit bounds the stack.
    let stack = (0..100).fold(Vec::new(), |payload, id| vlan(id, 0x8100, &payload));
    with(&frame(0x8100, &stack), |view| {
        assert_eq!(view.layers().count(), 32);
        assert_eq!(kinds(view), [DiagnosticKind::ResourceLimit]);
    });
}

#[test]
fn arp_messages_and_other_address_sizes() {
    let (a, b) = (([2, 0, 0, 0, 0, 1], [10, 0, 0, 1]), ([2, 0, 0, 0, 0, 2], [10, 0, 0, 2]));
    let probe = (a.0, [0; 4]);
    for (operation, sender, target, expected) in [
        (1, a, b, "Who has 10.0.0.2? Tell 10.0.0.1"),
        (1, a, a, "Announcement for 10.0.0.1"),
        (1, probe, b, "Who has 10.0.0.2? (address probe)"),
        (2, b, a, "10.0.0.2 is at 02:00:00:00:00:02"),
        (8, a, b, "Inverse request from 10.0.0.1 to 10.0.0.2"),
        (99, a, b, "Operation 99 from 10.0.0.1 to 10.0.0.2"),
    ] {
        with(&frame(0x0806, &arp(operation, sender, target)), |view| {
            assert_eq!(info(view), expected);
            assert_eq!(kinds(view), []);
        });
    }
    // Hardware addresses of 2 bytes and unknown protocol addresses of 3 bytes.
    let odd = [0, 15, 0x12, 0x34, 2, 3, 0, 1, 1, 1, 2, 2, 2, 3, 3, 4, 4, 4];
    with(&frame(0x0806, &odd), |view| {
        let expected = [
            "arp.src.hw=[2] 22..24",
            "arp.src.proto=[3] 24..27",
            "arp.dst.hw=[2] 27..29",
            "arp.dst.proto=[3] 29..32",
        ];
        assert_eq!(tree(view, 1)[6..], expected);
        assert_eq!(info(view), "Request");
    });
    // The largest sizes, which the packet does not hold.
    with(&frame(0x0806, &[0, 1, 8, 0, 255, 255, 0, 1]), |view| {
        let end = DiagnosticKind::UnexpectedEnd { needed: 255, available: 0 };
        assert_eq!(kinds(view), [end]);
    });
}

#[test]
fn neighbor_solicitation_has_exact_values_and_ranges() {
    #[rustfmt::skip]
    let data = [
        0x6B, 0x91, 0x23, 0x45, 0, 32, 58, 255, // DSCP 46, ECN 1, flow 0x12345
        0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0xFF, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        135, 0, 0x79, 0x9A, 0, 0, 0, 0, // checksum worked out separately
        0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        1, 1, 2, 0, 0, 0, 0, 1,
    ];
    on_link(229, &data, data.len(), |view| {
        let expected = [
            "ipv6 0..40",
            "ipv6.version=6 0..1",
            "ipv6.tclass.dscp=46 0..2",
            "ipv6.tclass.ecn=1 1..2",
            "ipv6.flow=74565 1..4",
            "ipv6.plen=32 4..6",
            "ipv6.nxt=58 6..7",
            "ipv6.hlim=255 7..8",
            "ipv6.src=fe80::1 8..24",
            "ipv6.dst=ff02::1 24..40",
            "icmpv6 40..72",
            "icmpv6.type=135 40..41",
            "icmpv6.code=0 41..42",
            "icmpv6.checksum=31130 42..44",
            "icmpv6.checksum.status=1 42..44",
            "icmpv6.nd.ns.target_address=fe80::2 48..64",
            "icmpv6.opt.type=1 64..72",
            "icmpv6.opt.length_oct=8 65..66",
            "icmpv6.opt.linkaddr=02:00:00:00:00:01 66..72",
        ];
        assert_eq!(tree(view, 0), expected);
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "Neighbor solicitation: who has fe80::2?");
        let endpoints = view.dissection().endpoints().addresses.unwrap();
        assert_eq!(endpoints.0.to_string(), "fe80::1");
        assert_eq!(endpoints.1.to_string(), "ff02::1");
    });
}

#[test]
fn router_advertisement_options() {
    let mut options = octetry_testkit::ndp_prefix();
    options.extend([5, 1, 0, 0, 0, 0, 5, 0xDC]);
    options.extend([25, 3, 0, 0, 0, 0, 7, 8]);
    options.extend(B);
    options.extend([200, 1, 9, 9, 9, 9, 9, 9]);
    let body = [&[0, 0, 0x75, 0x30, 0, 0, 3, 0xE8][..], &options].concat();
    let data = v6_frame(58, 2, message(false, 134, 0, [64, 0xC0, 7, 8], &body));
    with(&data, |view| {
        let expected = [
            "icmpv6.nd.ra.cur_hop_limit=64 58..59",
            "icmpv6.nd.ra.flag.m=true 59..60",
            "icmpv6.nd.ra.flag.o=true 59..60",
            "icmpv6.nd.ra.router_lifetime=1800 60..62",
            "icmpv6.nd.ra.reachable_time=30000 62..66",
            "icmpv6.nd.ra.retrans_timer=1000 66..70",
            "icmpv6.opt.type=3 70..102",
            "icmpv6.opt.length_oct=32 71..72",
            "icmpv6.opt.prefix.length=64 72..73",
            "icmpv6.opt.prefix.flag.l=true 73..74",
            "icmpv6.opt.prefix.flag.a=true 73..74",
            "icmpv6.opt.prefix.valid_lifetime=86400 74..78",
            "icmpv6.opt.prefix.preferred_lifetime=14400 78..82",
            "icmpv6.opt.prefix=2001:db8:: 86..102",
            "icmpv6.opt.type=5 102..110",
            "icmpv6.opt.length_oct=8 103..104",
            "icmpv6.opt.mtu=1500 106..110",
            "icmpv6.opt.type=25 110..134",
            "icmpv6.opt.length_oct=24 111..112",
            "icmpv6.opt.rdnss.lifetime=1800 114..118",
            "icmpv6.opt.rdnss=2001:db8::2 118..134",
            "icmpv6.opt.type=200 134..142",
            "icmpv6.opt.length_oct=8 135..136",
            "icmpv6.opt.data=[6] 136..142",
        ];
        assert_eq!(tree(view, 2)[5..], expected);
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "Router advertisement, prefix 2001:db8::/64");
    });
}

#[test]
fn neighbor_discovery_option_lengths() {
    let solicitation = |options: &[u8]| {
        v6_frame(58, 2, message(false, 135, 0, [0; 4], &[&B[..], options].concat()))
    };
    with(&solicitation(&[1, 0, 2, 0, 0, 0, 0, 1]), |view| {
        let text = "neighbor discovery option has a length of zero";
        assert_eq!(kinds(view), [DiagnosticKind::Malformed(text)]);
        assert_eq!(view.dissection().status(), PacketStatus::Malformed);
    });
    with(&solicitation(&[1, 2, 2, 0, 0, 0, 0, 1]), |view| {
        let end = DiagnosticKind::UnexpectedEnd { needed: 14, available: 6 };
        assert_eq!(kinds(view), [end]);
    });
    // A link address of another size is kept as bytes.
    with(&solicitation(&[1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), |view| {
        assert_eq!(field(view, &icmpv6::OPTION_MAC), None);
        assert_eq!(field(view, &icmpv6::OPTION_DATA), Some(FieldValue::Bytes(&[0; 14])));
        assert_eq!(kinds(view), []);
    });
}

#[test]
fn icmp_error_keeps_the_outer_endpoints() {
    let quoted = v4(17).build(&datagram(53122, 53, b"lost"));
    let error = message(true, 3, 3, [0; 4], &quoted[..28]);
    let data = frame(0x0800, &Ipv4Builder::new(1, [10, 0, 0, 9], [10, 0, 0, 1]).build(&error));
    with(&data, |view| {
        assert_eq!(protocols(view), ["eth", "ip", "icmp"]);
        let expected =
            ["icmp 34..70", "icmp.type=3 34..35", "icmp.code=3 35..36", "icmp.reason=771 34..36"];
        assert_eq!(tree(view, 2)[..4], expected);
        let expected = [
            "icmp.orig=[28] 42..70",
            "icmp.orig.proto=17 51..52",
            "icmp.orig.src=10.0.0.1 54..58",
            "icmp.orig.dst=10.0.0.2 58..62",
            "icmp.orig.srcport=53122 62..64",
            "icmp.orig.dstport=53 64..66",
        ];
        assert_eq!(tree(view, 2)[6..], expected);
        let text =
            "Destination unreachable (port unreachable) for UDP 10.0.0.1:53122 → 10.0.0.2:53";
        assert_eq!(info(view), text);
        let endpoints = view.dissection().endpoints();
        let outer = (Address::Ipv4([10, 0, 0, 9].into()), Address::Ipv4([10, 0, 0, 1].into()));
        assert_eq!((endpoints.addresses, endpoints.ports), (Some(outer), None));
        // The original packet is longer than its quote: this is normal.
        assert_eq!(kinds(view), []);
        assert_eq!(field(view, &icmp::CHECKSUM_STATUS), VALID);
    });
}

#[test]
fn icmp_quotes_of_any_length_and_content() {
    let whole = v4(6).build(&segment(1, 2, 2, &[], &[]));
    let mut fragment = whole.clone();
    fragment[7] = 1;
    let mut short_header = whole.clone();
    short_header[0] = 0x44;
    for len in 0..=whole.len() {
        for quoted in [&whole, &fragment, &short_header] {
            let error = message(true, 11, 0, [0; 4], &quoted[..len]);
            with(&frame(0x0800, &v4(1).build(&error)), |view| {
                assert_eq!(kinds(view), []);
                // Ports are read only where they are.
                let has_ports = len >= 24 && std::ptr::eq(quoted, &whole);
                assert_eq!(field(view, &icmp::ORIGINAL.source_port).is_some(), has_ports);
            });
        }
    }
    // An IPv6 packet cannot be quoted by ICMP for IPv4.
    let error = message(true, 11, 0, [0; 4], &ipv6(6, A, B, &[]));
    with(&frame(0x0800, &v4(1).build(&error)), |view| {
        assert!(view.find(&icmp::ORIGINAL.packet).next().is_some());
        assert_eq!(field(view, &icmp::ORIGINAL.source), None);
    });
}

#[test]
fn icmp_summaries() {
    let v4_info = |kind, code, rest, data: &[u8]| {
        with(&frame(0x0800, &v4(1).build(&message(true, kind, code, rest, data))), |view| {
            assert_eq!(field(view, &icmp::CHECKSUM_STATUS), VALID);
            info(view)
        })
    };
    assert_eq!(v4_info(8, 0, [0x12, 0x34, 0, 7], b"x"), "Echo request id=0x1234 seq=7");
    assert_eq!(v4_info(0, 0, [0, 1, 1, 0], b""), "Echo reply id=0x0001 seq=256");
    assert_eq!(
        v4_info(3, 4, [0, 0, 5, 0x78], b""),
        "Destination unreachable (fragmentation needed), MTU 1400"
    );
    assert_eq!(v4_info(5, 1, [10, 0, 0, 7], b""), "Redirect (for the host) to 10.0.0.7");
    assert_eq!(v4_info(13, 0, [0, 1, 0, 2], &[0; 12]), "Timestamp request id=0x0001 seq=2");
    assert_eq!(v4_info(12, 9, [20, 0, 0, 0], b""), "Parameter problem (code 9)");
    assert_eq!(v4_info(200, 0, [0; 4], b""), "Type 200");

    let v6_info = |kind, code, rest, data: &[u8]| {
        with(&v6_frame(58, 2, message(false, kind, code, rest, data)), |view| {
            assert_eq!(field(view, &icmpv6::CHECKSUM_STATUS), VALID);
            info(view)
        })
    };
    let quoted = ipv6(17, A, B, &datagram(4000, 53, &[]));
    assert_eq!(v6_info(128, 0, [0x12, 0x34, 0, 7], b"x"), "Echo request id=0x1234 seq=7");
    assert_eq!(
        v6_info(2, 0, [0, 0, 5, 0], &quoted),
        "Packet too big, MTU 1280 for UDP [2001:db8::1]:4000 → [2001:db8::2]:53"
    );
    assert_eq!(
        v6_info(1, 4, [0; 4], &quoted[..40]),
        "Destination unreachable (port unreachable) for UDP 2001:db8::1 → 2001:db8::2"
    );
    assert_eq!(v6_info(3, 0, [0; 4], b""), "Time exceeded (hop limit exceeded in transit)");
    assert_eq!(v6_info(133, 0, [0; 4], b""), "Router solicitation");
    let link = [2, 1, 2, 0, 0, 0, 0, 9];
    assert_eq!(
        v6_info(136, 0, [0x60, 0, 0, 0], &[&A[..], &link].concat()),
        "Neighbor advertisement: 2001:db8::1 is at 02:00:00:00:00:09"
    );
    assert_eq!(
        v6_info(137, 0, [0; 4], &[&A[..], &B].concat()),
        "Redirect: use 2001:db8::1 for 2001:db8::2"
    );
}

#[test]
fn ipv6_invalid_headers() {
    let good = frame(0x86DD, &ipv6(17, A, B, &datagram(1, 2, &[0; 4])));
    let patched = |offset: usize, value: u8| {
        let mut data = good.clone();
        data[offset] = value;
        data
    };
    with(&patched(14, 0x45), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::InvalidVersion { found: 4 }]);
        assert_eq!(protocols(view), ["eth", "ipv6"]);
    });
    with(&patched(19, 13), |view| {
        assert!(kinds(view).contains(&out_of_range("payload length", 13, 0, 12)));
        assert_eq!(protocols(view), ["eth", "ipv6", "udp"]);
    });
    with(&patched(19, 0), |view| {
        let text = "payload length is zero, using the frame length";
        assert!(kinds(view).contains(&DiagnosticKind::Anomaly(text)));
        assert_eq!(field(view, &udp::DESTINATION_PORT), Some(FieldValue::Unsigned(2)));
    });
    // Padding is not payload, and there may be no payload at all.
    let mut empty = frame(0x86DD, &ipv6(59, A, B, &[]));
    empty.resize(60, 0);
    with(&empty, |view| {
        assert_eq!(kinds(view), []);
        assert_eq!(view.dissection().undissected(), None);
        assert_eq!(info(view), "No next header (59)");
    });
}

#[test]
fn ipv6_extension_headers_are_walked() {
    // Hop-by-hop, destination options, routing (no segment left), atomic fragment, AH.
    let mut extensions = vec![60, 0, 5, 2, 0, 0, 1, 0];
    extensions.extend([43, 1, 0, 1, 1, 0, 1, 7, 0, 0, 0, 0, 0, 0, 0, 0]);
    extensions.extend([44, 2, 4, 0, 0, 0, 0, 0]);
    extensions.extend(B);
    extensions.extend([51, 0, 0, 0, 0, 0, 0, 9]);
    extensions.extend([6, 4, 0, 0, 0, 0, 0, 5, 0, 0, 0, 6]);
    extensions.extend([0xAB; 12]);
    let data = frame(
        0x86DD,
        &ipv6_with_checksum((A, B), (0, &extensions), (6, 16), segment(1, 2, 2, &[], &[])),
    );
    with(&data, |view| {
        let expected = [
            "ipv6.hopopts 54..62",
            "ipv6.hopopts.nxt=60 54..55",
            "ipv6.hopopts.len_oct=8 55..56",
            "ipv6.hopopts.opt.type=5 56..60",
            "ipv6.hopopts.opt.length=2 57..58",
            "ipv6.hopopts.opt.data=[2] 58..60",
            "ipv6.hopopts.opt.type=1 60..62",
            "ipv6.hopopts.opt.length=0 61..62",
            "ipv6.dstopts 62..78",
            "ipv6.dstopts.nxt=43 62..63",
            "ipv6.dstopts.len_oct=16 63..64",
            "ipv6.dstopts.opt.type=0 64..65",
            "ipv6.dstopts.opt.type=1 65..68",
            "ipv6.dstopts.opt.length=1 66..67",
            "ipv6.dstopts.opt.data=[1] 67..68",
            "ipv6.dstopts.opt.type=1 68..77",
            "ipv6.dstopts.opt.length=7 69..70",
            "ipv6.dstopts.opt.data=[7] 70..77",
            "ipv6.dstopts.opt.type=0 77..78",
            "ipv6.routing 78..102",
            "ipv6.routing.nxt=44 78..79",
            "ipv6.routing.len_oct=24 79..80",
            "ipv6.routing.type=4 80..81",
            "ipv6.routing.segleft=0 81..82",
            "ipv6.routing.data=[20] 82..102",
            "ipv6.routing.addr=2001:db8::2 86..102",
            "ipv6.fraghdr 102..110",
            "ipv6.fraghdr.nxt=51 102..103",
            "ipv6.fraghdr.offset=0 104..106",
            "ipv6.fraghdr.more=false 105..106",
            "ipv6.fraghdr.ident=9 106..110",
            "ah 110..134",
            "ah.next_header=6 110..111",
            "ah.hdr_len=24 111..112",
            "ah.spi=5 114..118",
            "ah.sequence=6 118..122",
            "ah.icv=[12] 122..134",
            "tcp 134..154",
        ];
        assert_eq!(tree(view, 2)[..expected.len()], expected);
        assert_eq!(kinds(view), []);
        // The pseudo header went through every extension header.
        assert_eq!(field(view, &tcp::CHECKSUM_STATUS), VALID);
    });
}

#[test]
fn ipv6_extension_header_errors() {
    // An endless chain of 8-byte headers stops at the layer limit.
    let chain = [60u8, 0, 1, 4, 0, 0, 0, 0].repeat(1000);
    with(&frame(0x86DD, &ipv6(60, A, B, &chain)), |view| {
        assert_eq!(view.layers().count(), 32);
        assert_eq!(kinds(view), [DiagnosticKind::ResourceLimit]);
    });
    with(&frame(0x86DD, &ipv6(0, A, B, &[59, 1, 1, 4, 0, 0, 0, 0])), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 14, available: 6 }]);
    });
    // An option longer than its header does not hide the payload.
    let long = [&[17, 0, 1, 5, 0, 0, 0, 0][..], &datagram(1, 2, &[])].concat();
    with(&frame(0x86DD, &ipv6(0, A, B, &long)), |view| {
        assert_eq!(kinds(view)[0], out_of_range("option data length", 5, 0, 4));
        assert_eq!(field(view, &udp::SOURCE_PORT), Some(FieldValue::Unsigned(1)));
    });
    let deprecated = [&[59, 2, 0, 0, 0, 0, 0, 0][..], &A].concat();
    with(&frame(0x86DD, &ipv6(43, A, B, &deprecated)), |view| {
        let text = "routing header type 0 is deprecated";
        assert_eq!(kinds(view), [DiagnosticKind::Anomaly(text)]);
        assert!(view.find(&ipv6_ext::ROUTING_ADDRESS).next().is_some());
    });
    with(&frame(0x86DD, &ipv6(51, A, B, &[59, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])), |view| {
        assert_eq!(kinds(view), [out_of_range("header length", 8, 12, 1028)]);
    });
}

#[test]
fn ipv6_fragments() {
    let whole = datagram(4000, 5000, &[0x5A; 100]);
    let fragment = |second: [u8; 2], part: &[u8]| {
        let header = [17, 0, second[0], second[1], 0, 0, 0, 7];
        frame(0x86DD, &ipv6(44, A, B, &[&header[..], part].concat()))
    };
    with(&fragment([0, 1], &whole[..56]), |view| {
        assert_eq!(protocols(view), ["eth", "ipv6", "ipv6.fraghdr", "udp"]);
        // The UDP length covers the other fragment too.
        let text = "no checksum, which IPv6 allows only for tunnels";
        assert_eq!(kinds(view), [DiagnosticKind::Anomaly(text)]);
    });
    with(&fragment([0, 56], &whole[56..]), |view| {
        assert_eq!(protocols(view), ["eth", "ipv6", "ipv6.fraghdr"]);
        assert_eq!(info(view), "UDP (17) fragment, offset 56, id 0x00000007");
        let rest = view.dissection().undissected().unwrap();
        assert_eq!((rest.reason, rest.range.len()), (OpaqueReason::Fragment, 52));
        assert_eq!(view.dissection().endpoints().ports, None);
        assert_eq!(kinds(view), []);
    });
}

#[test]
fn tcp_options_have_exact_values_and_ranges() {
    #[rustfmt::skip]
    let options = [
        2, 4, 5, 0xB4, 1, 3, 3, 7, 4, 2, 8, 10, 0, 0, 0, 100, 0, 0, 0, 99,
        5, 10, 0, 0, 3, 0xE8, 0, 0, 7, 0xD0, 34, 4, 0xAA, 0xBB, 0, 0xEE,
    ];
    let segment = segment(1, 2, 2, &options, &[]);
    let data = frame(0x0800, &v4(6).build_with_checksum(segment, 16));
    with(&data, |view| {
        let lines = tree(view, 2);
        let start = lines.iter().position(|l| l.starts_with("tcp.options=")).unwrap();
        let expected = [
            "tcp.options=[36] 54..90",
            "tcp.option_kind=2 54..58",
            "tcp.option_len=4 55..56",
            "tcp.options.mss_val=1460 56..58",
            "tcp.option_kind=1 58..59",
            "tcp.option_kind=3 59..62",
            "tcp.option_len=3 60..61",
            "tcp.options.wscale.shift=7 61..62",
            "tcp.options.wscale.multiplier=128 61..62",
            "tcp.option_kind=4 62..64",
            "tcp.option_len=2 63..64",
            "tcp.option_kind=8 64..74",
            "tcp.option_len=10 65..66",
            "tcp.options.timestamp.tsval=100 66..70",
            "tcp.options.timestamp.tsecr=99 70..74",
            "tcp.option_kind=5 74..84",
            "tcp.option_len=10 75..76",
            "tcp.options.sack_le=1000 76..80",
            "tcp.options.sack_re=2000 80..84",
            "tcp.option_kind=34 84..88",
            "tcp.option_len=4 85..86",
            "tcp.option_data=[2] 86..88",
            // What follows the end of the options is padding.
            "tcp.option_kind=0 88..89",
            "tcp.len=0 90..90",
        ];
        assert_eq!(lines[start..], expected);
        assert_eq!(kinds(view), []);
    });
}

#[test]
fn tcp_malformed_options() {
    let sack = "SACK option does not hold a whole number of blocks";
    let cases: [(&[u8], DiagnosticKind); 9] = [
        (&[2, 0, 0, 0], out_of_range("option length", 0, 2, 4)),
        (&[2, 1, 0, 0], out_of_range("option length", 1, 2, 4)),
        (&[2, 5, 5, 0xB4], out_of_range("option length", 5, 2, 4)),
        (&[1, 1, 1, 2], DiagnosticKind::Malformed("last option has no length byte")),
        (&[2, 3, 5, 0], out_of_range("MSS option length", 3, 4, 4)),
        (&[3, 2, 0, 0], out_of_range("window scale option length", 2, 3, 3)),
        (&[4, 3, 0, 0], out_of_range("SACK permitted option length", 3, 2, 2)),
        (&[8, 4, 0, 0], out_of_range("timestamps option length", 4, 10, 10)),
        (&[5, 2, 0, 0], DiagnosticKind::Malformed(sack)),
    ];
    for (options, expected) in cases {
        let segment = segment(1, 2, 2, options, b"data");
        with(&frame(0x0800, &v4(6).build_with_checksum(segment, 16)), |view| {
            assert_eq!(kinds(view), [expected], "{options:?}");
            assert_eq!(expected.severity(), Severity::Error);
            // The payload is still delimited by the header length.
            assert_eq!(field(view, &tcp::PAYLOAD_LENGTH), Some(FieldValue::Unsigned(4)));
        });
    }
    let segment = segment(1, 2, 2, &[3, 3, 15, 0], &[]);
    with(&frame(0x0800, &v4(6).build_with_checksum(segment, 16)), |view| {
        let text = "window scale is above 14, receivers use 14";
        assert_eq!(kinds(view), [DiagnosticKind::Anomaly(text)]);
        assert_eq!(field(view, &tcp::WINDOW_MULTIPLIER), Some(FieldValue::Unsigned(16384)));
    });
}

#[test]
fn ipv4_options_have_exact_values_and_ranges() {
    let mut builder = v4(17);
    #[rustfmt::skip]
    let options = vec![
        7, 7, 8, 10, 0, 0, 5, // record route, full
        68, 12, 13, 0x21, 10, 0, 0, 6, 0, 0, 0, 9, // address and timestamp, overflow 2
        148, 4, 0, 0, // router alert
        200, 3, 0xFF, 1, 0,
    ];
    builder.options = options;
    let data = frame(0x0800, &builder.build(&datagram(1, 2, &[])));
    with(&data, |view| {
        let lines = tree(view, 1);
        let start = lines.iter().position(|l| l.starts_with("ip.options=")).unwrap();
        let expected = [
            "ip.options=[28] 34..62",
            "ip.opt.type=7 34..41",
            "ip.opt.len=7 35..36",
            "ip.opt.ptr=8 36..37",
            "ip.opt.addr=10.0.0.5 37..41",
            "ip.opt.type=68 41..53",
            "ip.opt.len=12 42..43",
            "ip.opt.ptr=13 43..44",
            "ip.opt.overflow=2 44..45",
            "ip.opt.flag=1 44..45",
            "ip.opt.addr=10.0.0.6 45..49",
            "ip.opt.time_stamp=9 49..53",
            "ip.opt.type=148 53..57",
            "ip.opt.len=4 54..55",
            "ip.opt.ra=0 55..57",
            "ip.opt.type=200 57..60",
            "ip.opt.len=3 58..59",
            "ip.opt.data=[1] 59..60",
            "ip.opt.type=1 60..61",
            "ip.opt.type=0 61..62",
            "udp 62..70",
        ];
        assert_eq!(lines[start..start + expected.len()], expected);
        assert_eq!(kinds(view), []);
    });
    for (options, expected) in [
        ([7, 0, 0, 0], out_of_range("option length", 0, 2, 4)),
        ([7, 9, 4, 0], out_of_range("option length", 9, 2, 4)),
        ([7, 2, 1, 1], DiagnosticKind::Malformed("route option has no pointer")),
        ([68, 3, 5, 1], DiagnosticKind::Malformed("timestamp option is too short for its flag")),
        ([148, 3, 0, 1], out_of_range("router alert option length", 3, 4, 4)),
    ] {
        builder.options = options.to_vec();
        with(&frame(0x0800, &builder.build(&datagram(1, 2, &[]))), |view| {
            assert_eq!(kinds(view), [expected], "{options:?}");
            assert_eq!(protocols(view), ["eth", "ip", "udp"]);
        });
    }
}

/// Transport packets with a correct checksum, and the position of the checksum in the
/// whole frame.
fn checksummed() -> Vec<(Vec<u8>, usize, &'static FieldSpec)> {
    let (tcp_status, udp_status) = (&tcp::CHECKSUM_STATUS, &udp::CHECKSUM_STATUS);
    // An odd length: the last byte is padded with zero.
    let (segment, datagram) = (segment(1, 2, 0x18, &[], b"abc"), datagram(1, 2, b"abc"));
    let echo = |is_ipv4, kind| message(is_ipv4, kind, 0, [0, 1, 0, 1], b"abc");
    vec![
        (frame(0x0800, &v4(6).build_with_checksum(segment.clone(), 16)), 50, tcp_status),
        (frame(0x0800, &v4(17).build_with_checksum(datagram.clone(), 6)), 40, udp_status),
        (frame(0x0800, &v4(1).build(&echo(true, 8))), 36, &icmp::CHECKSUM_STATUS),
        (v6_frame(6, 16, segment), 70, tcp_status),
        (v6_frame(17, 6, datagram), 60, udp_status),
        (v6_frame(58, 2, echo(false, 128)), 56, &icmpv6::CHECKSUM_STATUS),
    ]
}

#[test]
fn checksums_left_to_the_network_card_are_not_problems() {
    // 192.168.1.10 to 93.184.216.34, TCP, 20 bytes; sums computed apart from the code.
    let addresses = 0xC0A8 + 0x010A + 0x5DB8 + 0xD822 + 6;
    let fold = |sum: u32| u16::try_from((sum & 0xFFFF) + (sum >> 16)).unwrap();
    let offloaded = |checksum: u16| {
        let mut header = segment(53123, 443, 0x10, &[], &[]);
        header[16..18].copy_from_slice(&checksum.to_be_bytes());
        let ip = Ipv4Builder::new(6, [192, 168, 1, 10], [93, 184, 216, 34]);
        frame(0x0800, &ip.build(&header))
    };
    for checksum in [0, fold(addresses), fold(addresses + 20)] {
        with(&offloaded(checksum), |view| {
            assert_eq!(field(view, &tcp::CHECKSUM_STATUS), Some(FieldValue::Unsigned(4)));
            assert_eq!(kinds(view), []);
        });
    }
    with(&offloaded(fold(addresses + 21)), |view| {
        assert_eq!(field(view, &tcp::CHECKSUM_STATUS), INVALID);
    });
}

#[test]
fn transport_checksums_are_judged_only_on_whole_datagrams() {
    for (data, at, status) in checksummed() {
        let name = status.name;
        with(&data, |view| {
            assert_eq!(field(view, status), VALID, "{name}");
            assert_eq!(kinds(view), [], "{name}");
        });
        let expected = u16::from_be_bytes([data[at], data[at + 1]]);
        let mut wrong = data.clone();
        wrong[at + 1] ^= 0xFF;
        let found = u16::from_be_bytes([wrong[at], wrong[at + 1]]);
        with(&wrong, |view| {
            assert_eq!(field(view, status), INVALID, "{name}");
            let kind = DiagnosticKind::InvalidChecksum { found, computed: expected };
            assert_eq!(kinds(view), [kind], "{name}");
            // A warning only: offload makes it common on outgoing packets.
            assert_eq!(view.dissection().status(), PacketStatus::Complete);
        });
        // Every damaged byte of the datagram is noticed.
        let transport = if data[12] == 0x08 { 34 } else { 54 };
        for i in transport + 8..data.len() {
            let mut damaged = data.clone();
            damaged[i] ^= 0x01;
            with(&damaged, |view| assert_ne!(field(view, status), VALID, "{name} byte {i}"));
        }
        // One byte was not captured: no verdict, even if the checksum is wrong.
        on_link(1, &wrong[..wrong.len() - 1], wrong.len(), |view| {
            assert_eq!(field(view, status), UNVERIFIED, "{name}");
            assert_eq!(kinds(view), [], "{name}");
        });
        // Padding is not covered.
        let mut padded = data.clone();
        padded.extend([0xEE; 9]);
        with(&padded, |view| assert_eq!(field(view, status), VALID, "{name}"));
        // The length of the packet is wrong, so the end of the datagram is unknown.
        let mut longer = data.clone();
        longer[if data[12] == 0x08 { 17 } else { 19 }] += 1;
        with(&longer, |view| assert_eq!(field(view, status), UNVERIFIED, "{name}"));
    }
}

#[test]
fn checksums_that_cannot_be_judged() {
    let status = |data: &[u8], spec| {
        with(data, |view| {
            let is_invalid =
                |k: &DiagnosticKind| matches!(k, DiagnosticKind::InvalidChecksum { .. });
            assert!(!kinds(view).iter().any(is_invalid));
            field(view, spec).map(|value| format!("{value:?}"))
        })
    };
    let unverified = Some("Unsigned(2)".to_owned());
    // First fragment.
    let mut fragment = v4(17);
    fragment.fragment = 0x2000;
    let data = frame(0x0800, &fragment.build_with_checksum(datagram(1, 2, &[0; 8]), 6));
    assert_eq!(status(&data, &udp::CHECKSUM_STATUS), unverified);
    // Source route with an address left: the final destination is in the option.
    for (pointer, expected) in [(4, "Unsigned(2)"), (8, "Unsigned(1)")] {
        let mut routed = v4(6);
        routed.options = vec![131, 7, pointer, 10, 0, 0, 9, 0];
        let segment = segment(1, 2, 2, &[], &[]);
        let data = frame(0x0800, &routed.build_with_checksum(segment, 16));
        assert_eq!(status(&data, &tcp::CHECKSUM_STATUS).as_deref(), Some(expected));
    }
    // Routing header with a segment left, then the home address option.
    let routing = [&[6, 2, 4, 1, 0, 0, 0, 0][..], &B].concat();
    let home = [&[6, 2, 1, 2, 0, 0, 201, 16][..], &A].concat();
    for (first, extension) in [(43, routing), (60, home)] {
        let segment = segment(1, 2, 2, &[], &[]);
        let packet = ipv6_with_checksum((A, B), (first, &extension), (6, 16), segment);
        assert_eq!(status(&frame(0x86DD, &packet), &tcp::CHECKSUM_STATUS), unverified);
    }
}

#[test]
fn an_all_zero_message_expects_all_ones() {
    with(&frame(0x0800, &v4(1).build(&[0; 8])), |view| {
        let kind = DiagnosticKind::InvalidChecksum { found: 0, computed: 0xFFFF };
        assert_eq!(kinds(view), [kind]);
    });
}

#[test]
fn link_types_reach_the_network_layer() {
    let v4 = v4(17).build(&datagram(1, 2, &[]));
    let v6 = ipv6_with_checksum((A, B), (6, &[]), (6, 16), segment(1, 2, 2, &[], &[]));
    let after = |prefix: [u8; 4], packet: &[u8]| [&prefix[..], packet].concat();
    let cases: [(u16, Vec<u8>, &[&str]); 14] = [
        (101, v4.clone(), &["raw", "ip", "udp"]),
        (101, v6.clone(), &["raw", "ipv6", "tcp"]),
        (228, v4.clone(), &["ip", "udp"]),
        (229, v6.clone(), &["ipv6", "tcp"]),
        (0, after([2, 0, 0, 0], &v4), &["null", "ip", "udp"]),
        (0, after([0, 0, 0, 2], &v4), &["null", "ip", "udp"]),
        (0, after([24, 0, 0, 0], &v6), &["null", "ipv6", "tcp"]),
        (0, after([0, 0, 0, 28], &v6), &["null", "ipv6", "tcp"]),
        (108, after([0, 0, 0, 30], &v6), &["null", "ipv6", "tcp"]),
        (108, after([0, 0, 0, 2], &v4), &["null", "ip", "udp"]),
        (113, sll(0x0800, &v4), &["sll", "ip", "udp"]),
        (113, sll(0x86DD, &v6), &["sll", "ipv6", "tcp"]),
        (276, sll2(0x0800, &v4), &["sll", "ip", "udp"]),
        (276, sll2(0x86DD, &v6), &["sll", "ipv6", "tcp"]),
    ];
    for (link, data, expected) in cases {
        on_link(link, &data, data.len(), |view| {
            assert_eq!(protocols(view), expected, "link type {link}");
            assert_eq!(kinds(view), [], "link type {link}");
        });
    }
}

#[test]
fn link_layer_fields_and_errors() {
    on_link(113, &sll(0x9000, &[]), 16, |view| {
        let expected = [
            "sll 0..16",
            "sll.pkttype=4 0..2",
            "sll.hatype=1 2..4",
            "sll.halen=6 4..6",
            "sll.src.eth=02:00:00:00:00:01 6..12",
            "sll.etype=36864 14..16",
        ];
        assert_eq!(tree(view, 0), expected);
    });
    on_link(276, &sll2(0x9000, &[]), 20, |view| {
        let expected = [
            "sll 0..20",
            "sll.etype=36864 0..2",
            "sll.ifindex=3 4..8",
            "sll.hatype=1 8..10",
            "sll.pkttype=4 10..11",
            "sll.halen=6 11..12",
            "sll.src.eth=02:00:00:00:00:01 12..18",
        ];
        assert_eq!(tree(view, 0), expected);
    });
    // Longer than the 8 bytes kept, and a protocol that is not an EtherType.
    let mut data = sll(4, &[1, 2]);
    data[5] = 20;
    on_link(113, &data, data.len(), |view| {
        assert_eq!(tree(view, 0)[4], "sll.src.other=[8] 6..14");
        assert_eq!(view.dissection().undissected().unwrap().reason, OpaqueReason::Unsupported);
        assert_eq!(kinds(view), []);
    });
    on_link(101, &[0x50, 0], 2, |view| {
        assert_eq!(kinds(view), [DiagnosticKind::InvalidVersion { found: 5 }]);
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 2);
    });
    for (len, status) in [(0, PacketStatus::Malformed), (20, PacketStatus::Truncated)] {
        on_link(101, &[], len, |view| assert_eq!(view.dissection().status(), status));
    }
    // LINKTYPE_LOOP is always big-endian.
    on_link(108, &[2, 0, 0, 0], 4, |view| {
        assert_eq!(kinds(view), [DiagnosticKind::Anomaly("unsupported address family")]);
        assert_eq!(info(view), "Address family 33554432");
    });
}

#[test]
fn ip_tunnels_show_the_inner_endpoints() {
    let inner = ipv6_with_checksum((A, B), (17, &[]), (17, 6), datagram(1, 2, b"x"));
    with(&frame(0x0800, &v4(41).build(&inner)), |view| {
        assert_eq!(protocols(view), ["eth", "ip", "ipv6", "udp"]);
        assert_eq!(field(view, &udp::CHECKSUM_STATUS), VALID);
        let inner = (Address::Ipv6(A.into()), Address::Ipv6(B.into()));
        assert_eq!(view.dissection().endpoints().addresses, Some(inner));
    });
    let unsupported = frame(0x0800, &v4(50).build(&[0; 8]));
    with(&unsupported, |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnsupportedProtocol(Route::IpProtocol(50))]);
    });
}

/// Records of a little-endian pcap file.
fn records(file: &[u8]) -> Vec<Vec<u8>> {
    let mut rest = &file[24..];
    let mut records = Vec::new();
    while !rest.is_empty() {
        let len = u32::from_le_bytes(rest[8..12].try_into().unwrap());
        let (record, tail) = rest[16..].split_at(usize::try_from(len).unwrap());
        records.push(record.to_vec());
        rest = tail;
    }
    records
}

#[test]
fn a_snaplen_never_makes_a_packet_malformed() {
    for (name, link) in [
        ("network.pcap", 1),
        ("raw_ip.pcap", 101),
        ("loopback.pcap", 0),
        ("linux_cooked.pcap", 113),
        ("linux_cooked_v2.pcap", 276),
    ] {
        let (_, file) = fixtures().into_iter().find(|(n, _)| *n == name).unwrap();
        for (index, data) in records(&file).iter().enumerate() {
            let full = on_link(link, data, data.len(), |view| view.dissection().status());
            // The only malformed packet is the one with a bad MSS option.
            assert_eq!(full == PacketStatus::Malformed, name == "network.pcap" && index == 13);
            if full == PacketStatus::Malformed {
                continue;
            }
            for cut in 0..data.len() {
                on_link(link, &data[..cut], data.len(), |view| {
                    let status = view.dissection().status();
                    assert_eq!(status, PacketStatus::Truncated, "{name} {index} cut {cut}");
                    let ipv4 = [&tcp::CHECKSUM_STATUS, &udp::CHECKSUM_STATUS];
                    assert!(ipv4.iter().all(|spec| field(view, spec) != INVALID));
                });
            }
        }
    }
}

#[test]
fn ipv4_header_checksum_is_still_independent() {
    let mut data = frame(0x0800, &v4(17).build(&datagram(1, 2, &[])));
    data[24] ^= 1;
    with(&data, |view| assert_eq!(field(view, &ipv4::CHECKSUM_STATUS), INVALID));
}
