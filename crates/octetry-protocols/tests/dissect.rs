//! Field values, byte ranges, diagnostics and partial results of each protocol.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    Address, Detail, DiagnosticKind, Dissection, DissectionView, Engine, FieldSpec, FieldValue,
    OpaqueReason, PacketStatus, ResourceLimits, Route,
};
use octetry_protocols::{default_registry, ethernet, ipv4, tcp, udp};
use octetry_testkit::{Ipv4Builder, ethernet as frame, packet, tcp as segment, udp as datagram};

/// SYN from 192.168.1.10:53123 to 93.184.216.34:443, bytes written by hand from the
/// RFCs. Both checksums were worked out separately.
const SYN: [u8; 58] = [
    0x02, 0, 0, 0, 0, 0x02, 0x02, 0, 0, 0, 0, 0x01, 0x08, 0x00, // Ethernet
    0x45, 0xB9, 0x00, 0x2C, 0x12, 0x34, 0x40, 0x00, 0x40, 0x06, 0x30, 0x52, // IPv4
    192, 168, 1, 10, 93, 184, 216, 34, // addresses
    0xCF, 0x83, 0x01, 0xBB, 0x00, 0x00, 0x03, 0xE8, 0x00, 0x00, 0x00, 0x00, // TCP
    0x61, 0xC2, 0xFA, 0xF0, 0xCE, 0xBA, 0x00, 0x07, // offset 6, AE CWR ECE SYN
    0x02, 0x04, 0x05, 0xB4, // MSS option
];

fn with<R>(data: &[u8], original_len: usize, test: impl FnOnce(DissectionView<'_>) -> R) -> R {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let original_len = u32::try_from(original_len).unwrap();
    let mut out = Dissection::default();
    test(engine.dissect(packet(data, original_len, 1), Detail::Fields, &mut out))
}

fn field<'a>(view: DissectionView<'a>, spec: &'static FieldSpec) -> Option<FieldValue<'a>> {
    view.find(spec).next().map(|f| f.value())
}

fn kinds(view: DissectionView<'_>) -> Vec<DiagnosticKind> {
    view.dissection().diagnostics().iter().map(|d| d.kind).collect()
}

fn out_of_range(what: &'static str, declared: u32, min: u32, max: u32) -> DiagnosticKind {
    DiagnosticKind::LengthOutOfRange { what, declared, min, max }
}

fn protocols(view: DissectionView<'_>) -> Vec<&'static str> {
    view.layers().map(|l| l.protocol().spec().short_name).collect()
}

fn info(view: DissectionView<'_>) -> String {
    let mut text = String::new();
    view.layers().next_back().unwrap().write_info(&mut text).unwrap();
    text
}

fn ip(protocol: u8) -> Ipv4Builder {
    Ipv4Builder::new(protocol, [10, 0, 0, 1], [10, 0, 0, 2])
}

fn ipv4_frame(protocol: u8, payload: &[u8]) -> Vec<u8> {
    frame(0x0800, &ip(protocol).build(payload))
}

/// Same, with a correct TCP checksum.
fn tcp_frame(mut segment: Vec<u8>) -> Vec<u8> {
    segment[16..18].fill(0);
    frame(0x0800, &ip(6).build_with_checksum(segment, 16))
}

#[test]
fn hand_written_packet_has_exact_values_and_ranges() {
    use FieldValue::{Bool, Bytes, Ipv4, Mac, Unsigned};
    let expected: [(&FieldSpec, FieldValue<'_>, u32, u32); 46] = [
        (&ethernet::DESTINATION, Mac([2, 0, 0, 0, 0, 2]), 0, 6),
        (&ethernet::SOURCE, Mac([2, 0, 0, 0, 0, 1]), 6, 12),
        (&ethernet::ETHERTYPE, Unsigned(0x0800), 12, 14),
        (&ipv4::VERSION, Unsigned(4), 14, 15),
        (&ipv4::HEADER_LENGTH, Unsigned(20), 14, 15),
        (&ipv4::DSCP, Unsigned(46), 15, 16),
        (&ipv4::ECN, Unsigned(1), 15, 16),
        (&ipv4::TOTAL_LENGTH, Unsigned(44), 16, 18),
        (&ipv4::IDENTIFICATION, Unsigned(0x1234), 18, 20),
        (&ipv4::FLAGS, Unsigned(2), 20, 21),
        (&ipv4::FLAG_RESERVED, Bool(false), 20, 21),
        (&ipv4::FLAG_DF, Bool(true), 20, 21),
        (&ipv4::FLAG_MF, Bool(false), 20, 21),
        (&ipv4::FRAGMENT_OFFSET, Unsigned(0), 20, 22),
        (&ipv4::TTL, Unsigned(64), 22, 23),
        (&ipv4::PROTOCOL, Unsigned(6), 23, 24),
        (&ipv4::CHECKSUM, Unsigned(0x3052), 24, 26),
        (&ipv4::CHECKSUM_STATUS, Unsigned(1), 24, 26),
        (&ipv4::SOURCE, Ipv4([192, 168, 1, 10].into()), 26, 30),
        (&ipv4::DESTINATION, Ipv4([93, 184, 216, 34].into()), 30, 34),
        (&tcp::SOURCE_PORT, Unsigned(53123), 34, 36),
        (&tcp::DESTINATION_PORT, Unsigned(443), 36, 38),
        (&tcp::SEQUENCE, Unsigned(1000), 38, 42),
        (&tcp::ACKNOWLEDGMENT, Unsigned(0), 42, 46),
        (&tcp::HEADER_LENGTH, Unsigned(24), 46, 47),
        (&tcp::FLAGS, Unsigned(0x1C2), 46, 48),
        (&tcp::FLAG_AE, Bool(true), 46, 47),
        (&tcp::FLAG_CWR, Bool(true), 47, 48),
        (&tcp::FLAG_ECE, Bool(true), 47, 48),
        (&tcp::FLAG_URG, Bool(false), 47, 48),
        (&tcp::FLAG_ACK, Bool(false), 47, 48),
        (&tcp::FLAG_PSH, Bool(false), 47, 48),
        (&tcp::FLAG_RST, Bool(false), 47, 48),
        (&tcp::FLAG_SYN, Bool(true), 47, 48),
        (&tcp::FLAG_FIN, Bool(false), 47, 48),
        (&tcp::WINDOW, Unsigned(64240), 48, 50),
        (&tcp::CHECKSUM, Unsigned(0xCEBA), 50, 52),
        (&tcp::CHECKSUM_STATUS, Unsigned(1), 50, 52),
        (&tcp::URGENT_POINTER, Unsigned(7), 52, 54),
        (&tcp::OPTIONS, Bytes(&[2, 4, 5, 0xB4]), 54, 58),
        (&tcp::OPTION_KIND, Unsigned(2), 54, 58),
        (&tcp::OPTION_LENGTH, Unsigned(4), 55, 56),
        (&tcp::MSS, Unsigned(1460), 56, 58),
        (&tcp::PAYLOAD_LENGTH, Unsigned(0), 58, 58),
        (&tcp::TCP.root, FieldValue::None, 34, 58),
        (&ipv4::IPV4.root, FieldValue::None, 14, 34),
    ];
    with(&SYN, SYN.len(), |view| {
        for (spec, value, start, end) in expected {
            let found = view.find(spec).next().unwrap_or_else(|| panic!("{} missing", spec.name));
            assert_eq!(found.value(), value, "{}", spec.name);
            let range = found.range();
            assert_eq!((range.start(), range.end()), (start, end), "{}", spec.name);
        }
        // The roots of TCP and IPv4 are in the list; that of Ethernet is not.
        assert_eq!(view.dissection().tree().len(), expected.len() + 1);
        assert_eq!(protocols(view), ["Ethernet", "IPv4", "TCP"]);
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "53123 → 443 SYN ECE CWR AE");
        assert_eq!(view.dissection().endpoints().ports, Some((53123, 443)));
    });
}

#[test]
fn every_truncation_keeps_the_fields_before_it() {
    let udp = ipv4_frame(17, &datagram(1, 2, b"payload"));
    for full in [&SYN[..], &udp] {
        let total = with(full, full.len(), |v| v.dissection().tree().len());
        let mut previous = 0;
        for cut in 0..full.len() {
            // Bytes lost to the snaplen: never an error.
            let snaplen = with(&full[..cut], full.len(), |view| {
                assert_eq!(view.dissection().status(), PacketStatus::Truncated, "cut {cut}");
                view.dissection().tree().len()
            });
            assert!(snaplen >= previous && snaplen <= total + 1, "cut {cut}");
            previous = snaplen.max(previous) - 1;
            // Same bytes, but the packet really ended there: always an error.
            with(&full[..cut], cut, |view| {
                assert_eq!(view.dissection().status(), PacketStatus::Malformed, "cut {cut}");
            });
        }
    }
    with(&SYN[..36], SYN.len(), |view| {
        assert_eq!(field(view, &tcp::SOURCE_PORT), Some(FieldValue::Unsigned(53123)));
        assert_eq!(field(view, &tcp::DESTINATION_PORT), Some(FieldValue::Unavailable));
        assert_eq!(field(view, &tcp::SEQUENCE), None);
        assert_eq!(kinds(view), [DiagnosticKind::CaptureTruncated { needed: 2, available: 0 }]);
    });
}

#[test]
fn ethernet_type_and_length_boundaries() {
    let payload = [0u8; 1500];
    with(&frame(1500, &payload), 1514, |view| {
        assert_eq!(field(view, &ethernet::LENGTH), Some(FieldValue::Unsigned(1500)));
        assert_eq!(field(view, &ethernet::ETHERTYPE), None);
        assert_eq!(kinds(view), []);
        let mut text = String::new();
        view.layers().next().unwrap().write_info(&mut text).unwrap();
        assert_eq!(text, "IEEE 802.3 length 1500");
    });
    for undefined in [1501, 0x05FF] {
        with(&frame(undefined, &payload), 1514, |view| {
            assert!(matches!(kinds(view)[..], [DiagnosticKind::Malformed(_)]));
        });
    }
    with(&frame(0x0600, &payload), 1514, |view| {
        let route = Route::EtherType(0x0600);
        assert_eq!(kinds(view), [DiagnosticKind::UnsupportedProtocol(route)]);
        assert_eq!(view.dissection().status(), PacketStatus::Complete);
    });
    // 802.3: padding is excluded and a length beyond the frame is an error.
    with(&frame(5, &[9; 46]), 60, |view| {
        let rest = view.dissection().undissected().unwrap();
        assert_eq!((rest.range.start(), rest.range.end()), (17, 19));
    });
    with(&frame(47, &[9; 46]), 60, |view| {
        assert_eq!(kinds(view), [out_of_range("payload length", 47, 0, 46)]);
    });
    with(&frame(0x888E, &[]), 14, |view| assert_eq!(info(view), "802.1X (0x888e)"));
}

#[test]
fn ipv4_options_shift_the_payload() {
    for words in 1..=10usize {
        let mut builder = ip(17);
        builder.options = vec![1; words * 4];
        let data = frame(0x0800, &builder.build(&datagram(7, 8, &[])));
        with(&data, data.len(), |view| {
            assert_eq!(field(view, &ipv4::OPTIONS), Some(FieldValue::Bytes(&builder.options)));
            assert_eq!(field(view, &udp::SOURCE_PORT), Some(FieldValue::Unsigned(7)));
            assert_eq!(kinds(view), []);
        });
    }
}

#[test]
fn ipv4_invalid_headers() {
    let good = ipv4_frame(17, &datagram(1, 2, &[]));
    let patched = |offset: usize, value: u8| {
        let mut data = good.clone();
        data[offset] = value;
        data
    };
    with(&patched(14, 0x65), 42, |view| {
        assert_eq!(kinds(view), [DiagnosticKind::InvalidVersion { found: 6 }]);
        assert_eq!(protocols(view), ["Ethernet", "IPv4"]);
        assert_eq!(view.dissection().undissected().unwrap().range.start(), 15);
    });
    // IHL below 5: fixed fields are kept, the payload is not guessed.
    with(&patched(14, 0x44), 42, |view| {
        assert_eq!(kinds(view), [out_of_range("header length", 16, 20, 60)]);
        assert_eq!(field(view, &ipv4::SOURCE), Some(FieldValue::Ipv4([10, 0, 0, 1].into())));
        assert_eq!(field(view, &ipv4::CHECKSUM_STATUS), Some(FieldValue::Unsigned(2)));
        assert_eq!(protocols(view), ["Ethernet", "IPv4"]);
    });
    // Header longer than the packet.
    with(&patched(14, 0x4F), 42, |view| {
        let end = DiagnosticKind::UnexpectedEnd { needed: 40, available: 8 };
        assert_eq!(kinds(view), [end]);
    });
    // Total length below the header length.
    with(&patched(17, 19), 42, |view| {
        let invalid = out_of_range("total length", 19, 20, 28);
        assert!(kinds(view).contains(&invalid));
        assert_eq!(protocols(view), ["Ethernet", "IPv4"]);
    });
    // Total length beyond the frame: reported, and the payload is still decoded.
    with(&patched(17, 29), 42, |view| {
        let invalid = out_of_range("total length", 29, 20, 28);
        assert!(kinds(view).contains(&invalid));
        assert_eq!(protocols(view), ["Ethernet", "IPv4", "UDP"]);
    });
    with(&patched(20, 0xC0), 42, |view| {
        assert!(kinds(view).contains(&DiagnosticKind::Anomaly("reserved IPv4 flag is set")));
        assert_eq!(field(view, &ipv4::FLAG_RESERVED), Some(FieldValue::Bool(true)));
    });
}

#[test]
fn ipv4_checksum_is_judged_only_when_computed() {
    let mut data = SYN;
    data[24] ^= 0xFF;
    with(&data, data.len(), |view| {
        let found = 0xCF52;
        assert_eq!(kinds(view), [DiagnosticKind::InvalidChecksum { found, computed: 0x3052 }]);
        assert_eq!(field(view, &ipv4::CHECKSUM_STATUS), Some(FieldValue::Unsigned(0)));
        // A warning: the payload is decoded and the packet is not malformed.
        assert_eq!(protocols(view), ["Ethernet", "IPv4", "TCP"]);
        assert_eq!(view.dissection().status(), PacketStatus::Complete);
    });
    with(&data[..33], data.len(), |view| {
        assert_eq!(field(view, &ipv4::CHECKSUM_STATUS), Some(FieldValue::Unsigned(2)));
    });
    // Zero: left to the network card, which had not sent the packet yet.
    data[24..26].fill(0);
    with(&data, data.len(), |view| {
        assert_eq!(kinds(view), []);
        assert_eq!(field(view, &ipv4::CHECKSUM_STATUS), Some(FieldValue::Unsigned(4)));
    });
}

#[test]
fn ipv4_zero_total_length_uses_the_frame() {
    let mut data = SYN;
    data[17] = 0;
    // Keeps the checksum right: 0x002C moved from the length to the sum.
    data[24..26].copy_from_slice(&(0x3052u16 + 0x2C).to_be_bytes());
    with(&data, data.len(), |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::Anomaly(_)]));
        assert_eq!(field(view, &tcp::DESTINATION_PORT), Some(FieldValue::Unsigned(443)));
    });
}

#[test]
fn ethernet_padding_is_not_payload() {
    let mut data = tcp_frame(segment(1, 2, 0x10, &[], &[]));
    data.resize(60, 0xEE);
    with(&data, 60, |view| {
        assert_eq!(field(view, &tcp::PAYLOAD_LENGTH), Some(FieldValue::Unsigned(0)));
        assert_eq!(view.dissection().undissected(), None);
    });
}

#[test]
fn fragments() {
    let whole = datagram(4000, 5000, &[0x5A; 100]);
    let mut builder = ip(17);
    // First fragment: ports are readable and the UDP length exceeds the fragment.
    builder.fragment = 0x2000;
    let first = frame(0x0800, &builder.build(&whole[..56]));
    with(&first, first.len(), |view| {
        assert_eq!(protocols(view), ["Ethernet", "IPv4", "UDP"]);
        assert_eq!(kinds(view), []);
        assert_eq!(view.dissection().status(), PacketStatus::Complete);
    });
    // Later fragments start with data that must not be read as a header.
    for (fragment, offset) in [(0x2007u16, 56), (0x0007, 56), (0x1FFF, 65528)] {
        for protocol in [6, 17] {
            builder.fragment = fragment;
            builder.protocol = protocol;
            let data = frame(0x0800, &builder.build(&whole[56..]));
            with(&data, data.len(), |view| {
                assert_eq!(protocols(view), ["Ethernet", "IPv4"]);
                assert_eq!(field(view, &ipv4::FRAGMENT_OFFSET), Some(FieldValue::Unsigned(offset)));
                assert_eq!(view.dissection().endpoints().ports, None);
                let rest = view.dissection().undissected().unwrap();
                assert_eq!((rest.reason, rest.range.len()), (OpaqueReason::Fragment, 52));
                assert_eq!(kinds(view), []);
            });
        }
    }
    // A header split between fragments is incomplete, not malformed.
    builder.fragment = 0x2000;
    builder.protocol = 6;
    let tiny = frame(0x0800, &builder.build(&segment(1, 2, 2, &[], &[])[..8]));
    with(&tiny, tiny.len(), |view| {
        let split = DiagnosticKind::ContinuesInFragment { needed: 4, available: 0 };
        assert_eq!(kinds(view), [split]);
        assert_eq!(view.dissection().status(), PacketStatus::Truncated);
    });
}

#[test]
fn unsupported_ip_protocol_is_a_note() {
    let data = ipv4_frame(132, &[8, 0, 0, 0]);
    with(&data, data.len(), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnsupportedProtocol(Route::IpProtocol(132))]);
        assert_eq!(info(view), "SCTP (132)");
        assert_eq!(view.dissection().undissected().unwrap().reason, OpaqueReason::Unsupported);
    });
}

#[test]
fn tcp_every_data_offset() {
    for words in 0..=15u8 {
        let mut tcp_bytes = segment(1, 2, 0x18, &[], &[0; 40]);
        tcp_bytes[12] = words << 4;
        let data = tcp_frame(tcp_bytes.clone());
        with(&data, data.len(), |view| {
            let header = u64::from(words) * 4;
            assert_eq!(field(view, &tcp::HEADER_LENGTH), Some(FieldValue::Unsigned(header)));
            // Fixed fields survive a bad offset.
            assert_eq!(field(view, &tcp::URGENT_POINTER), Some(FieldValue::Unsigned(0)));
            if words < 5 {
                assert!(matches!(
                    kinds(view)[..],
                    [DiagnosticKind::LengthOutOfRange { what: "header length", .. }]
                ));
                assert_eq!(field(view, &tcp::PAYLOAD_LENGTH), None);
            } else {
                assert_eq!(kinds(view), []);
                let len = FieldValue::Unsigned(60 - header);
                assert_eq!(field(view, &tcp::PAYLOAD_LENGTH), Some(len));
            }
        });
    }
    // Options announced beyond the segment.
    let mut tcp_bytes = segment(1, 2, 2, &[], &[]);
    tcp_bytes[12] = 0x60;
    let data = tcp_frame(tcp_bytes.clone());
    with(&data, data.len(), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 4, available: 0 }]);
    });
}

#[test]
fn tcp_each_flag_alone_and_extreme_values() {
    let flags = [
        (0x100, &tcp::FLAG_AE),
        (0x80, &tcp::FLAG_CWR),
        (0x40, &tcp::FLAG_ECE),
        (0x20, &tcp::FLAG_URG),
        (0x10, &tcp::FLAG_ACK),
        (0x08, &tcp::FLAG_PSH),
        (0x04, &tcp::FLAG_RST),
        (0x02, &tcp::FLAG_SYN),
        (0x01, &tcp::FLAG_FIN),
    ];
    for (bit, _) in flags {
        let data = tcp_frame(segment(1, 2, bit, &[], &[]));
        with(&data, data.len(), |view| {
            for (other, spec) in flags {
                assert_eq!(field(view, spec), Some(FieldValue::Bool(other == bit)), "{bit:#x}");
            }
        });
    }
    let mut tcp_bytes = vec![0xFF; 60];
    tcp_bytes[12] = 0xF1;
    // Valid options: no operation.
    tcp_bytes[20..].fill(1);
    let data = tcp_frame(tcp_bytes.clone());
    with(&data, data.len(), |view| {
        let max = FieldValue::Unsigned(u32::MAX.into());
        assert_eq!(field(view, &tcp::SEQUENCE), Some(max));
        assert_eq!(field(view, &tcp::FLAGS), Some(FieldValue::Unsigned(0x1FF)));
        assert_eq!(kinds(view), []);
    });
    tcp_bytes[12] = 0xFF;
    let data = tcp_frame(tcp_bytes.clone());
    with(&data, data.len(), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::Anomaly("reserved TCP bits are set")]);
    });
}

#[test]
fn udp_lengths_and_checksum_presence() {
    for declared in 0..=20u16 {
        let mut bytes = datagram(53122, 5300, &[1; 8]);
        bytes[4..6].copy_from_slice(&declared.to_be_bytes());
        let data = ipv4_frame(17, &bytes);
        with(&data, data.len(), |view| {
            let kind = out_of_range("datagram length", declared.into(), 8, 16);
            let expected = if (8..=16).contains(&declared) { vec![] } else { vec![kind] };
            assert_eq!(kinds(view), expected, "length {declared}");
            assert_eq!(field(view, &udp::CHECKSUM_STATUS), Some(FieldValue::Unsigned(3)));
            if declared >= 8 {
                let len = view.dissection().undissected().map_or(0, |u| u.range.len());
                assert_eq!(len, u32::from(declared - 8).min(8));
            }
        });
    }
    let data = frame(0x0800, &ip(17).build_with_checksum(datagram(1, 2, b"x"), 6));
    with(&data, data.len(), |view| {
        assert_eq!(field(view, &udp::CHECKSUM_STATUS), Some(FieldValue::Unsigned(1)));
        let addresses = (Address::Ipv4([10, 0, 0, 1].into()), Address::Ipv4([10, 0, 0, 2].into()));
        assert_eq!(view.dissection().endpoints().addresses, Some(addresses));
    });
}

#[test]
fn field_names_are_unique_and_aliases_are_not_names() {
    let registry = default_registry().unwrap();
    let mut names: Vec<_> = registry.fields().map(|f| f.name).collect();
    for alias in registry.fields().flat_map(|f| f.aliases) {
        assert!(!names.contains(alias), "{alias}");
    }
    let count = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), count);
}
