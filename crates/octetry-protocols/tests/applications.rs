//! Application protocols: values, ranges, summaries, damaged and hostile messages.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    Detail, DiagnosticKind, Dissection, DissectionView, Dissector, Engine, FieldSpec, FieldValue,
    OpaqueReason, PacketStatus, RegistryBuilder, ResourceLimits, Route,
};
use octetry_protocols::{
    default_registry,
    dhcp::{self, Dhcp},
    dns::{self, Dns, Transport},
    http::{self, Http},
    quic::{self, Quic},
    tls::{self, Tls},
};
use octetry_testkit::{
    Ipv4Builder, application_frames, check, client_hello, dhcp as dhcp_message, dns_message,
    dns_name, dns_record, ethernet, packet, server_hello, tcp, tls_record, udp,
};

static UDP_DNS: Dns = Dns(Transport::Udp);
static TCP_DNS: Dns = Dns(Transport::Tcp);
static MDNS: Dns = Dns(Transport::Multicast);

/// Dissects bytes as the only layer, so that ranges count from their start.
fn alone<R>(
    dissector: &'static dyn Dissector,
    data: &[u8],
    original_len: usize,
    test: impl FnOnce(DissectionView<'_>) -> R,
) -> R {
    let mut builder = RegistryBuilder::default();
    builder.register(dissector, &[Route::LinkType(1000)]).unwrap();
    let engine = Engine::new(builder.build(), ResourceLimits::default());
    let packet = packet(data, u32::try_from(original_len).unwrap(), 1000);
    check(&engine, ResourceLimits::default(), packet);
    let mut out = Dissection::default();
    test(engine.dissect(packet, Detail::Fields, &mut out))
}

fn whole<R>(
    dissector: &'static dyn Dissector,
    data: &[u8],
    test: impl FnOnce(DissectionView<'_>) -> R,
) -> R {
    alone(dissector, data, data.len(), test)
}

fn kinds(view: DissectionView<'_>) -> Vec<DiagnosticKind> {
    view.dissection().diagnostics().iter().map(|d| d.kind).collect()
}

fn info(view: DissectionView<'_>) -> String {
    let mut text = String::new();
    view.layers().next_back().unwrap().write_info(&mut text).unwrap();
    text
}

fn values<'a>(view: DissectionView<'a>, spec: &'static FieldSpec) -> Vec<FieldValue<'a>> {
    view.find(spec).map(|f| f.value()).collect()
}

fn texts<'a>(view: DissectionView<'a>, spec: &'static FieldSpec) -> Vec<&'a str> {
    let text = |value| match value {
        FieldValue::Str(text) => text,
        other => panic!("{}: {other:?}", spec.name),
    };
    values(view, spec).into_iter().map(text).collect()
}

fn numbers(view: DissectionView<'_>, spec: &'static FieldSpec) -> Vec<u64> {
    let number = |value| match value {
        FieldValue::Unsigned(number) => number,
        other => panic!("{}: {other:?}", spec.name),
    };
    values(view, spec).into_iter().map(number).collect()
}

type Expected<'a> = (&'static FieldSpec, FieldValue<'a>, u32, u32);

/// Compares the first occurrence of each field.
fn assert_fields(view: DissectionView<'_>, expected: &[Expected<'_>]) {
    for (spec, value, start, end) in expected {
        let found = view.find(spec).next().unwrap_or_else(|| panic!("{} missing", spec.name));
        assert_eq!(found.value(), *value, "{}", spec.name);
        assert_eq!((found.range().start(), found.range().end()), (*start, *end), "{}", spec.name);
    }
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let byte = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
    digits.chunks(2).map(byte).collect()
}

/// Every cut is truncated if the capture lost the end, and never panics if it did not.
fn cuts(dissector: &'static dyn Dissector, data: &[u8]) {
    for cut in 0..data.len() {
        alone(dissector, &data[..cut], data.len(), |view| {
            assert_eq!(view.dissection().status(), PacketStatus::Truncated, "cut {cut}");
        });
        whole(dissector, &data[..cut], |_| ());
    }
}

#[test]
fn summaries_of_the_fixture() {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let mut lines = Vec::new();
    for frame in application_frames() {
        let packet = packet(&frame, u32::try_from(frame.len()).unwrap(), 1);
        check(&engine, ResourceLimits::default(), packet);
        let view = engine.dissect(packet, Detail::Fields, &mut out);
        assert_eq!(view.dissection().status(), PacketStatus::Complete);
        let name = view.layers().next_back().unwrap().protocol().spec().short_name;
        lines.push(format!("{name}: {}", info(view)));
    }
    assert_eq!(
        lines,
        [
            "DNS: Query A example.com",
            "DNS: Response A example.com → 93.184.216.34",
            "DNS: Response AAAA www.example.com → 2001:db8::1",
            "DNS: Response HTTPS example.com → .",
            "DNS: Response A missing.example.com NXDOMAIN",
            "DNS: Response PTR _ipp._tcp.local → Office Printer._ipp._tcp.local",
            "DNS: Response MX example.com → mx.example.net",
            "DHCP: DHCP Discover",
            "DHCP: DHCP Offer",
            "HTTP: GET /index.html",
            "HTTP: 200 OK",
            "TCP: 80 → 53200 PSH ACK Len=11",
            "TLS: Client Hello example.com",
            "TCP: 53201 → 443 PSH ACK Len=422",
            "TLS: Server Hello, Change Cipher Spec, Application Data",
            "TLS: Alert Handshake Failure",
            "QUIC: Initial DCID=d1d1d1d1d1d1d1d1",
            "QUIC: Version Negotiation DCID=d1d1d1d1d1d1d1d1",
            "QUIC: Retry DCID=d1d1d1d1d1d1d1d1",
            "QUIC: Initial, Handshake DCID=d1d1d1d1d1d1d1d1",
            "QUIC: Protected",
        ]
    );
}

#[test]
fn a_port_alone_does_not_make_a_protocol() {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    for (protocol, port) in [(6, 53), (6, 80), (6, 443), (17, 443)] {
        let payload = [0x02; 40];
        let transport = if protocol == 6 {
            tcp(50000, port, 0x18, &[], &payload)
        } else {
            udp(50000, port, &payload)
        };
        let frame = ethernet(0x0800, &Ipv4Builder::new(protocol, [1; 4], [2; 4]).build(&transport));
        let packet = packet(&frame, u32::try_from(frame.len()).unwrap(), 1);
        let view = engine.dissect(packet, Detail::Fields, &mut out);
        assert_eq!(view.layers().count(), 3, "port {port}");
        assert_eq!(kinds(view), [], "port {port}");
        let rest = view.dissection().undissected().unwrap();
        assert_eq!((rest.range.len(), rest.reason), (40, OpaqueReason::Data));
    }
}

/// Written by hand from RFC 1035: `www.a.io CNAME a.io`, then `a.io A 10.0.0.1`.
const DNS_RESPONSE: [u8; 64] = [
    0xBE, 0xEF, 0x85, 0xA3, 0, 1, 0, 2, 0, 0, 0, 0, // header
    3, b'w', b'w', b'w', 1, b'a', 2, b'i', b'o', 0, 0, 1, 0, 1, // question, at 12
    0xC0, 12, 0, 5, 0, 1, 0, 0, 1, 0, 0, 2, 0xC0, 16, // CNAME, at 26
    0xC0, 38, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1, // A, at 40: two jumps
    0, 0, 0, 0, 0, 0, 0, 0, // outside the message
];

#[test]
fn dns_exact_values_and_ranges() {
    use FieldValue::{Bool, Ipv4, Str, Unsigned};
    let data = &DNS_RESPONSE[..56];
    whole(&UDP_DNS, data, |view| {
        assert_fields(
            view,
            &[
                (&dns::ID, Unsigned(0xBEEF), 0, 2),
                (&dns::FLAGS, Unsigned(0x85A3), 2, 4),
                (&dns::FLAG_RESPONSE, Bool(true), 2, 3),
                (&dns::OPCODE, Unsigned(0), 2, 3),
                (&dns::FLAG_AUTHORITATIVE, Bool(true), 2, 3),
                (&dns::FLAG_TRUNCATED, Bool(false), 2, 3),
                (&dns::FLAG_RECURSION_DESIRED, Bool(true), 2, 3),
                (&dns::FLAG_RECURSION_AVAILABLE, Bool(true), 3, 4),
                (&dns::FLAG_RESERVED, Bool(false), 3, 4),
                (&dns::FLAG_AUTHENTICATED, Bool(true), 3, 4),
                (&dns::FLAG_CHECKING_DISABLED, Bool(false), 3, 4),
                (&dns::RCODE, Unsigned(3), 3, 4),
                (&dns::QUESTION_COUNT, Unsigned(1), 4, 6),
                (&dns::ANSWER_COUNT, Unsigned(2), 6, 8),
                (&dns::QUESTIONS, FieldValue::None, 12, 26),
                (&dns::QUESTION, FieldValue::None, 12, 26),
                (&dns::QUERY_NAME, Str("www.a.io"), 12, 22),
                (&dns::QUERY_TYPE, Unsigned(1), 22, 24),
                (&dns::QUERY_CLASS, Unsigned(1), 24, 26),
                (&dns::ANSWERS, FieldValue::None, 26, 56),
                (&dns::RECORD, FieldValue::None, 26, 40),
                (&dns::RECORD_NAME, Str("www.a.io"), 26, 28),
                (&dns::RECORD_TYPE, Unsigned(5), 28, 30),
                (&dns::RECORD_CLASS, Unsigned(1), 30, 32),
                (&dns::TTL, Unsigned(256), 32, 36),
                (&dns::DATA_LENGTH, Unsigned(2), 36, 38),
                (&dns::CANONICAL_NAME, Str("a.io"), 38, 40),
                (&dns::ADDRESS, Ipv4([10, 0, 0, 1].into()), 52, 56),
            ],
        );
        assert_eq!(texts(view, &dns::RECORD_NAME), ["www.a.io", "a.io"]);
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "Response A www.a.io NXDOMAIN");
    });
    whole(&UDP_DNS, &DNS_RESPONSE, |view| {
        assert_eq!(kinds(view), [DiagnosticKind::Anomaly("data after the DNS message")]);
        assert_eq!(view.dissection().undissected().unwrap().range.start(), 56);
    });
    cuts(&UDP_DNS, data);
    for cut in 0..data.len() {
        whole(&UDP_DNS, &data[..cut], |view| {
            assert_eq!(view.dissection().status(), PacketStatus::Malformed, "cut {cut}");
        });
    }
}

#[test]
fn dns_record_types() {
    let frames = application_frames();
    let message = |index: usize, header: usize| frames[index][header..].to_vec();
    whole(&UDP_DNS, &message(0, 42), |view| {
        assert_eq!(numbers(view, &dns::EDNS_SIZE), [1232]);
        assert_eq!(values(view, &dns::EDNS_DO), [FieldValue::Bool(true)]);
        assert_eq!(numbers(view, &dns::EDNS_CODE), [10]);
        assert_eq!(values(view, &dns::EDNS_DATA), [FieldValue::Bytes(&[1, 2, 3, 4, 5, 6, 7, 8])]);
        assert_eq!(texts(view, &dns::RECORD_NAME), ["."]);
    });
    whole(&UDP_DNS, &message(3, 42), |view| {
        assert_eq!(numbers(view, &dns::SVCB_PRIORITY), [1]);
        assert_eq!(numbers(view, &dns::SVCB_KEY), [1, 4]);
        assert_eq!(texts(view, &dns::SVCB_ALPN), ["h3", "h2"]);
        let hint = FieldValue::Ipv4([93, 184, 216, 34].into());
        assert_eq!(values(view, &dns::SVCB_IPV4), [hint]);
    });
    whole(&UDP_DNS, &message(4, 42), |view| {
        assert_eq!(texts(view, &dns::SOA_PRIMARY), ["ns.example.com"]);
        assert_eq!(texts(view, &dns::SOA_MAILBOX), ["admin.example.com"]);
        assert_eq!(numbers(view, &dns::SOA_SERIAL), [7]);
        assert_eq!(numbers(view, &dns::SOA_MINIMUM), [86_400]);
    });
    whole(&MDNS, &message(5, 42), |view| {
        assert_eq!(numbers(view, &dns::RECORD_CLASS), [1, 1, 1]);
        let flush = [false, true, true].map(FieldValue::Bool);
        assert_eq!(values(view, &dns::CACHE_FLUSH), flush);
        assert_eq!(numbers(view, &dns::SRV_PORT), [631]);
        assert_eq!(texts(view, &dns::SRV_TARGET), ["printer.local"]);
        assert_eq!(texts(view, &dns::TEXT), ["paper=A4"]);
        assert_eq!(kinds(view), []);
    });
    // Unknown type, wrong address length, and an address outside the Internet class.
    let records = [
        dns_record(&[0], 4000, 1, b"??"),
        dns_record(&[0], 1, 1, b"abc"),
        dns_record(&[0], 1, 3, b"abcdef"),
    ];
    whole(&UDP_DNS, &dns_message(0x8000, &[], [&records, &[], &[]]), |view| {
        let raw = [&b"??"[..], b"abc", b"abcdef"].map(FieldValue::Bytes);
        assert_eq!(values(view, &dns::DATA), raw);
        assert_eq!(kinds(view), [DiagnosticKind::InvalidLength { declared: 3, min: 4, max: 4 }]);
        assert_eq!(info(view), "Response TYPE4000 . → (2 bytes)");
    });
}

#[test]
fn dns_names_are_escaped() {
    let label = [&[9][..], b"a.b\\\x1b\0\xC3\xA9 ", &[0]].concat();
    let record = dns_record(&label, 16, 1, b"\x05\x1b[31m");
    whole(&UDP_DNS, &dns_message(0x8000, &[], [&[record], &[], &[]]), |view| {
        let name = r"a\.b\\\027\000\195\169 ";
        assert_eq!(texts(view, &dns::RECORD_NAME), [name]);
        assert_eq!(info(view), format!("Response TXT {name} → \\u{{1b}}[31m"));
    });
}

#[test]
fn dns_hostile_names_are_refused() {
    // The answer starts at byte 12.
    let answer = |name: &[u8]| {
        let record = dns_record(name, 1, 1, &[1; 4]);
        dns_message(0x8000, &[], [&[record], &[], &[]])
    };
    for name in [
        &[0xC0, 12][..],      // to itself
        &[0xC0, 14],          // forward
        &[0xFF, 0xFF],        // far forward
        &[0xC0, 0],           // into the header
        &[1, b'a', 0xC0, 12], // loop through a label
        &[0x40, 0],           // reserved label types
        &[0x80, 0],
    ] {
        whole(&UDP_DNS, &answer(name), |view| {
            assert_eq!(kinds(view), [DiagnosticKind::MalformedField], "{name:?}");
            assert_eq!(values(view, &dns::RECORD_NAME), [FieldValue::Unavailable]);
        });
    }

    // Exactly 255 bytes is the longest name allowed.
    let long = |last: usize| {
        let label = |len| "x".repeat(len);
        dns_name(&[label(63), label(63), label(63), label(last)].join("."))
    };
    assert_eq!(long(61).len(), 255);
    whole(&UDP_DNS, &answer(&long(61)), |view| {
        assert_eq!(kinds(view), []);
        assert_eq!(texts(view, &dns::RECORD_NAME)[0].len(), 253);
    });
    whole(&UDP_DNS, &answer(&long(62)), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::MalformedField]);
    });
    // The same limit reached through a pointer.
    let first = dns_record(&long(61), 1, 1, &[1; 4]);
    let second = dns_record(&[1, b'y', 0xC0, 12], 1, 1, &[1; 4]);
    whole(&UDP_DNS, &dns_message(0x8000, &[], [&[first, second], &[], &[]]), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::MalformedField]);
    });

    // A chain of pointers, each to the previous one: 32 are followed, not more. The
    // record data starts at byte 23 with a root name; pointer number i is at 24 + 2i.
    let targets = std::iter::once(23).chain((0..39u8).map(|i| 24 + 2 * i));
    let data: Vec<u8> = std::iter::once(0).chain(targets.flat_map(|t| [0xC0, t])).collect();
    for (last, expected) in [(30, vec![]), (31, vec![DiagnosticKind::MalformedField])] {
        let records =
            [dns_record(&[0], 4000, 1, &data), dns_record(&[0xC0, 24 + 2 * last], 1, 1, &[1; 4])];
        whole(&UDP_DNS, &dns_message(0x8000, &[], [&records, &[], &[]]), |view| {
            assert_eq!(kinds(view), expected);
        });
    }
}

#[test]
fn dns_text_amplification_is_bounded() {
    // Each 12-byte record names 253 escaped characters, about 1000 bytes of text.
    let label = [&[63][..], &[0xFF; 63]].concat();
    let name = [&label.repeat(3)[..], &[61], &[0xFF; 61], &[0]].concat();
    let mut records = vec![dns_record(&name, 4000, 1, &[])];
    records.extend(vec![dns_record(&[0xC0, 12], 4000, 1, &[]); 1000]);
    // `whole` also checks that both levels of detail agree.
    whole(&UDP_DNS, &dns_message(0x8000, &[], [&records, &[], &[]]), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::ResourceLimit]);
        let kept: usize = texts(view, &dns::RECORD_NAME).iter().map(|t| t.len()).sum();
        assert!(kept > 200_000 && kept <= 256 * 1024, "{kept}");
    });
}

#[test]
fn dns_over_tcp() {
    let message = &DNS_RESPONSE[..56];
    let framed = [&[0, 56][..], message].concat();
    let two = framed.repeat(2);
    whole(&TCP_DNS, &two, |view| {
        // Pointers count from the start of each message, not of the segment.
        let names = ["www.a.io", "a.io", "www.a.io", "a.io"];
        assert_eq!(texts(view, &dns::RECORD_NAME), names);
        assert_eq!(numbers(view, &dns::TCP_LENGTH), [56, 56]);
        assert_eq!(kinds(view), []);
    });
    cuts(&TCP_DNS, &two);
    // The end is in the next segment.
    for cut in 1..framed.len() {
        whole(&TCP_DNS, &framed[..cut], |view| {
            assert!(matches!(kinds(view)[..], [DiagnosticKind::ContinuesInStream { .. }]), "{cut}");
            assert_eq!(view.dissection().status(), PacketStatus::Complete);
        });
    }
    // The prefix is too short for the message it carries: that is an error.
    let mut short = framed.clone();
    short[1] = 50;
    whole(&TCP_DNS, &short, |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::UnexpectedEnd { .. }]));
    });
}

#[test]
fn dns_over_tcp_with_the_prefix_in_another_segment() {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let mut seen = |payload: &[u8]| {
        let segment = tcp(50001, 53, 0x18, &[], payload);
        let frame = ethernet(0x0800, &Ipv4Builder::new(6, [1; 4], [2; 4]).build(&segment));
        let packet = packet(&frame, u32::try_from(frame.len()).unwrap(), 1);
        check(&engine, ResourceLimits::default(), packet);
        let view = engine.dissect(packet, Detail::Fields, &mut out);
        assert_eq!(view.dissection().status(), PacketStatus::Complete);
        let last = view.layers().next_back().unwrap().protocol().spec().short_name;
        (last, info(view), numbers(view, &dns::TCP_LENGTH).len())
    };
    // The identifier would be taken for a length, whether or not the counts could fit.
    for id in [[0x12, 0x34], [0xFF, 0xFF], [0, 29], [0, 27]] {
        let mut query = dns_message(0x0100, &[], [&[], &[], &[]]);
        query[5] = 1;
        query.extend([dns_name("example.com"), vec![0, 1, 0, 1]].concat());
        query[..2].copy_from_slice(&id);
        assert_eq!(query.len(), 29);
        assert_eq!(seen(&query), ("DNS", "Query A example.com".into(), 0), "{id:?}");
        // Not all of it: data of the stream, not a malformed message.
        assert_eq!(seen(&query[..28]).0, "TCP");
        let framed = [&[0, 29][..], &query].concat();
        assert_eq!(seen(&framed), ("DNS", "Query A example.com".into(), 1));
        assert_eq!(seen(&framed.repeat(2)), ("DNS", "Query A example.com".into(), 2));
    }
    assert_eq!(seen(&[0, 29]).0, "TCP");
    let response = &DNS_RESPONSE[..56];
    assert_eq!(seen(response), ("DNS", "Response A www.a.io NXDOMAIN".into(), 0));
}

#[test]
fn dns_truncated_response() {
    let mut data = DNS_RESPONSE[..26].to_vec();
    data[2..4].copy_from_slice(&[0x83, 0x80]);
    data[7] = 0;
    whole(&UDP_DNS, &data, |view| {
        assert_eq!(info(view), "Response A www.a.io (truncated)");
    });
    data[2] = 0x81;
    whole(&UDP_DNS, &data, |view| {
        assert_eq!(info(view), "Response A www.a.io (no answer)");
    });
    let mut data = DNS_RESPONSE[..56].to_vec();
    data[2..4].copy_from_slice(&[0x83, 0x80]);
    whole(&UDP_DNS, &data, |view| {
        assert_eq!(info(view), "Response A www.a.io → 10.0.0.1 (truncated)");
    });
}

#[test]
fn dns_extended_response_code() {
    // Header code, high bits of the OPT record, whole code, summary.
    for (low, high, code, name) in [
        (7, 1, 23, "BADCOOKIE"),
        (0, 1, 16, "BADVERS"),
        (7, 0, 7, "YXRRSET"),
        (3, 0xFF, 4083, "RCODE4083"),
        (0, 0, 0, "(no answer)"),
    ] {
        let mut data = DNS_RESPONSE[..26].to_vec();
        data[2..4].copy_from_slice(&[0x81, 0x80 | low]);
        data[7] = 0;
        data[11] = 1;
        data.extend([0, 0, 41, 4, 0xD0, high, 0, 0, 0, 0, 0]);
        whole(&UDP_DNS, &data, |view| {
            assert_fields(
                view,
                &[
                    (&dns::RCODE, FieldValue::Unsigned(low.into()), 3, 4),
                    (&dns::EDNS_RCODE, FieldValue::Unsigned(high.into()), 31, 32),
                    (&dns::EXTENDED_RCODE, FieldValue::Unsigned(code), 31, 32),
                ],
            );
            assert_eq!(kinds(view), []);
            assert_eq!(info(view), format!("Response A www.a.io {name}"));
        });
    }
    whole(&UDP_DNS, &DNS_RESPONSE[..56], |view| {
        assert_eq!(view.find(&dns::EXTENDED_RCODE).count(), 0);
    });
}

#[test]
fn missing_bytes_are_counted_from_the_start_of_the_structure() {
    let record = tls_record(23, &[0xEE; 16_384]);
    let present = &record[..5 + 5000];
    whole(&Tls, present, |view| {
        let more = DiagnosticKind::ContinuesInStream { needed: 16_384, available: 5000 };
        assert_eq!(kinds(view), [more]);
        let range = view.dissection().diagnostics()[0].range;
        assert_eq!((range.start(), range.end()), (5, 5005));
        assert_eq!(values(view, &tls::APP_DATA), [FieldValue::Bytes(&present[5..])]);
        assert_eq!(view.dissection().undissected(), None);
    });
    alone(&Tls, present, record.len(), |view| {
        let cut = DiagnosticKind::CaptureTruncated { needed: 16_384, available: 5000 };
        assert_eq!(kinds(view), [cut]);
    });
    // Same for the protected part of a QUIC packet, and with nothing present at all.
    whole(&Quic, &[0xE0, 0, 0, 0, 1, 0, 0, 9, 1, 2], |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 9, available: 2 }]);
    });
    whole(&Tls, &record[..5], |view| {
        let more = DiagnosticKind::ContinuesInStream { needed: 16_384, available: 0 };
        assert_eq!(kinds(view), [more]);
    });
}

#[test]
fn dhcp_exact_values_and_ranges() {
    use FieldValue::{Bool, Bytes, Ipv4, Mac, Str, Unsigned};
    let options: [(u8, &[u8]); 6] = [
        (53, &[3]),
        (50, &[10, 0, 0, 9]),
        (54, &[10, 0, 0, 1]),
        (12, b"nas"),
        (55, &[1, 3]),
        (61, &[1, 2]),
    ];
    let mut data = dhcp_message(1, &options);
    data[12..16].copy_from_slice(&[10, 0, 0, 8]);
    data[108..113].copy_from_slice(b"a.pxe");
    data.extend([0; 4]);
    whole(&Dhcp, &data, |view| {
        assert_fields(
            view,
            &[
                (&dhcp::OPERATION, Unsigned(1), 0, 1),
                (&dhcp::HARDWARE_TYPE, Unsigned(1), 1, 2),
                (&dhcp::HARDWARE_LENGTH, Unsigned(6), 2, 3),
                (&dhcp::HOPS, Unsigned(0), 3, 4),
                (&dhcp::TRANSACTION_ID, Unsigned(0xDEAD_BEEF), 4, 8),
                (&dhcp::SECONDS, Unsigned(0), 8, 10),
                (&dhcp::FLAGS, Unsigned(0x8000), 10, 12),
                (&dhcp::FLAG_BROADCAST, Bool(true), 10, 11),
                (&dhcp::CLIENT_ADDRESS, Ipv4([10, 0, 0, 8].into()), 12, 16),
                (&dhcp::YOUR_ADDRESS, Ipv4([0; 4].into()), 16, 20),
                (&dhcp::SERVER_ADDRESS, Ipv4([0; 4].into()), 20, 24),
                (&dhcp::RELAY_ADDRESS, Ipv4([0; 4].into()), 24, 28),
                (&dhcp::CLIENT_MAC, Mac([2, 0, 0, 0, 0, 1]), 28, 34),
                (&dhcp::SERVER_NAME, Str(""), 44, 44),
                (&dhcp::BOOT_FILE, Str("a.pxe"), 108, 113),
                (&dhcp::COOKIE, Unsigned(0x6382_5363), 236, 240),
                (&dhcp::OPTION, FieldValue::None, 240, 243),
                (&dhcp::OPTION_CODE, Unsigned(53), 240, 241),
                (&dhcp::OPTION_LENGTH, Unsigned(1), 241, 242),
                (&dhcp::MESSAGE_TYPE, Unsigned(3), 242, 243),
                (&dhcp::REQUESTED_ADDRESS, Ipv4([10, 0, 0, 9].into()), 245, 249),
                (&dhcp::SERVER_ID, Ipv4([10, 0, 0, 1].into()), 251, 255),
                (&dhcp::HOST_NAME, Str("nas"), 257, 260),
                (&dhcp::REQUEST_ITEM, Unsigned(1), 262, 263),
                (&dhcp::OPTION_VALUE, Bytes(&[1, 2]), 266, 268),
                (&dhcp::PADDING, Bytes(&[0; 4]), 269, 273),
            ],
        );
        assert_eq!(numbers(view, &dhcp::OPTION_CODE), [53, 50, 54, 12, 55, 61, 255]);
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "DHCP Request");
    });
    cuts(&Dhcp, &data);
}

#[test]
fn dhcp_damaged_messages() {
    // Wrong option length: reported, kept as bytes, and the next option is decoded.
    whole(&Dhcp, &dhcp_message(2, &[(54, &[1, 2, 3]), (3, &[1; 6]), (53, &[5])]), |view| {
        let invalid = |declared, max| DiagnosticKind::InvalidLength { declared, min: 4, max };
        assert_eq!(kinds(view), [invalid(3, 4), invalid(6, 252)]);
        assert_eq!(info(view), "DHCP ACK");
    });
    // Option longer than the message.
    let mut data = dhcp_message(1, &[(53, &[1]), (12, b"abc")]);
    data[244] = 200;
    whole(&Dhcp, &data, |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::UnexpectedEnd { .. }]));
    });
    let mut data = dhcp_message(1, &[(53, &[1])]);
    data.pop();
    whole(&Dhcp, &data, |view| {
        let missing = DiagnosticKind::Anomaly("DHCP options without an end marker");
        assert_eq!(kinds(view), [missing]);
    });
    data[236] = 0;
    data[2] = 17;
    data[108] = 0xFF;
    whole(&Dhcp, &data, |view| {
        let length = DiagnosticKind::InvalidLength { declared: 17, min: 0, max: 16 };
        let cookie = DiagnosticKind::Anomaly("no DHCP magic cookie: plain BOOTP");
        assert_eq!(kinds(view), [length, cookie]);
        assert_eq!(info(view), "BOOTP Request");
        // Not UTF-8: shown as bytes.
        assert_eq!(values(view, &dhcp::BOOT_FILE), [FieldValue::Bytes(&[0xFF])]);
    });
}

#[test]
fn http_exact_values_and_ranges() {
    use FieldValue::{Str, Unsigned};
    let data = b"POST /a b HTTP/1.1\r\nHost:\t x.io \r\nContent-Length: 3\nEmpty:\r\n\r\nabc";
    whole(&Http, data, |view| {
        assert_fields(
            view,
            &[
                (&http::REQUEST_LINE, Str("POST /a b HTTP/1.1"), 0, 18),
                (&http::METHOD, Str("POST"), 0, 4),
                (&http::TARGET, Str("/a b"), 5, 9),
                (&http::REQUEST_VERSION, Str("HTTP/1.1"), 10, 18),
                (&http::HEADER, Str("Host:\t x.io "), 20, 32),
                (&http::HEADER_NAME, Str("Host"), 20, 24),
                (&http::HEADER_VALUE, Str("x.io"), 27, 31),
                (&http::HOST, Str("x.io"), 27, 31),
                (&http::CONTENT_LENGTH, Unsigned(3), 50, 51),
            ],
        );
        assert_eq!(texts(view, &http::HEADER_VALUE), ["x.io", "3", ""]);
        assert_eq!(kinds(view), []);
        let body = view.dissection().undissected().unwrap();
        assert_eq!((body.range.start(), body.range.end()), (62, 65));
        assert_eq!(info(view), "POST /a b");
    });
    cuts(&Http, data);
    whole(&Http, b"HTTP/1.0 404 Not Found\r\nServer: s\r\n\r\n", |view| {
        assert_fields(
            view,
            &[
                (&http::RESPONSE_VERSION, Str("HTTP/1.0"), 0, 8),
                (&http::STATUS_CODE, Unsigned(404), 9, 12),
                (&http::PHRASE, Str("Not Found"), 13, 22),
                (&http::SERVER, Str("s"), 32, 33),
            ],
        );
        assert_eq!(info(view), "404 Not Found");
        assert_eq!(view.dissection().undissected(), None);
    });
    whole(&Http, b"HTTP/1.1 204\r\n\r\n", |view| assert_eq!(info(view), "204"));
}

#[test]
fn http_segments_and_damage() {
    // Not the start of a message: opaque, and not an error.
    for data in [&b"<html>"[..], b"GETTY /", b"GET", b"GET lost in a body\r\n", b"\r\n"] {
        whole(&Http, data, |view| {
            assert_eq!(kinds(view), []);
            assert_eq!(view.dissection().undissected().unwrap().reason, OpaqueReason::Data);
        });
    }
    // Headers go on in the next segment.
    for data in [&b"GET /long"[..], b"GET / HTTP/1.1\r\nHost: a", b"GET / HTTP/1.1\r\n"] {
        whole(&Http, data, |view| {
            let more = DiagnosticKind::ContinuesInStream { needed: 1, available: 0 };
            assert_eq!(kinds(view), [more]);
            assert_eq!(view.dissection().status(), PacketStatus::Complete);
        });
    }
    whole(&Http, b"GET /long", |view| assert_eq!(info(view), "GET /long"));
    let damaged = b"HTTP/1.1 2x0 OK\r\nno colon\r\n folded\r\nContent-Length: +5\r\n\r\n";
    whole(&Http, damaged, |view| {
        let malformed = DiagnosticKind::MalformedField;
        let folded = DiagnosticKind::Anomaly("folded HTTP header line");
        assert_eq!(kinds(view), [malformed, malformed, folded, malformed]);
    });
    let many = format!("GET / HTTP/1.1\r\n{}\r\n", "a: b\r\n".repeat(1000));
    whole(&Http, many.as_bytes(), |view| {
        assert_eq!(kinds(view), [DiagnosticKind::ResourceLimit]);
        assert_eq!(view.find(&http::HEADER).count(), 128);
    });
    whole(&Http, b"GET /\x1b[2J HTTP/1.1\r\n\r\n", |view| {
        assert_eq!(info(view), "GET /\\u{1b}[2J");
    });
}

/// ClientHello of RFC 8448, section 3, in its record.
const RFC8448_CLIENT_HELLO: &str = "16 03 01 00 c4 01 00 00 c0 03 03 cb 34 ec b1 e7 81 63
    ba 1c 38 c6 da cb 19 6a 6d ff a2 1a 8d 99 12 ec 18 a2 ef 62 83
    02 4d ec e7 00 00 06 13 01 13 03 13 02 01 00 00 91 00 00 00 0b
    00 09 00 00 06 73 65 72 76 65 72 ff 01 00 01 00 00 0a 00 14 00
    12 00 1d 00 17 00 18 00 19 01 00 01 01 01 02 01 03 01 04 00 23
    00 00 00 33 00 26 00 24 00 1d 00 20 99 38 1d e5 60 e4 bd 43 d2
    3d 8e 43 5a 7d ba fe b3 c0 6e 51 c1 3c ae 4d 54 13 69 1e 52 9a
    af 2c 00 2b 00 03 02 03 04 00 0d 00 20 00 1e 04 03 05 03 06 03
    02 03 08 04 08 05 08 06 04 01 05 01 06 01 02 01 04 02 05 02 06
    02 02 02 00 2d 00 02 01 01 00 1c 00 02 40 01";

#[test]
fn tls_client_hello_of_rfc_8448() {
    use FieldValue::{Bytes, Str, Unsigned};
    let data = hex(RFC8448_CLIENT_HELLO);
    assert_eq!(data.len(), 201);
    whole(&Tls, &data, |view| {
        assert_fields(
            view,
            &[
                (&tls::RECORD, FieldValue::None, 0, 201),
                (&tls::CONTENT_TYPE, Unsigned(22), 0, 1),
                (&tls::RECORD_VERSION, Unsigned(0x0301), 1, 3),
                (&tls::RECORD_LENGTH, Unsigned(196), 3, 5),
                (&tls::MESSAGE, FieldValue::None, 5, 201),
                (&tls::MESSAGE_TYPE, Unsigned(1), 5, 6),
                (&tls::MESSAGE_LENGTH, Unsigned(192), 6, 9),
                (&tls::HELLO_VERSION, Unsigned(0x0303), 9, 11),
                (&tls::RANDOM, Bytes(&data[11..43]), 11, 43),
                (&tls::SESSION_ID_LENGTH, Unsigned(0), 43, 44),
                (&tls::CIPHER_SUITES_LENGTH, Unsigned(6), 44, 46),
                (&tls::EXTENSIONS_LENGTH, Unsigned(145), 54, 56),
                (&tls::SNI, Str("server"), 65, 71),
                (&tls::KEY, Bytes(&data[114..146]), 114, 146),
            ],
        );
        assert_eq!(numbers(view, &tls::CIPHER_SUITE), [0x1301, 0x1303, 0x1302]);
        assert_eq!(numbers(view, &tls::EXTENSION_TYPE), [0, 0xFF01, 10, 35, 51, 43, 13, 45, 28]);
        let groups = [0x1D, 0x17, 0x18, 0x19, 0x100, 0x101, 0x102, 0x103, 0x104];
        assert_eq!(numbers(view, &tls::SUPPORTED_GROUP), groups);
        assert_eq!(numbers(view, &tls::KEY_SHARE_GROUP), [0x1D]);
        assert_eq!(numbers(view, &tls::SUPPORTED_VERSION), [0x0304]);
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "Client Hello server");
    });
    cuts(&Tls, &data);
    // Cut by the segment, not by the capture: a note, never an error.
    for cut in 1..data.len() {
        whole(&Tls, &data[..cut], |view| {
            assert!(matches!(kinds(view)[..], [DiagnosticKind::ContinuesInStream { .. }]), "{cut}");
        });
        // The name ends at byte 71.
        assert_eq!(tls::client_hello_sni(&data[..cut]), (cut >= 71).then_some("server"));
    }
}

#[test]
fn tls_hybrid_key_share_alpn_and_grease() {
    whole(&Tls, &client_hello("example.com"), |view| {
        assert_eq!(texts(view, &tls::ALPN_PROTOCOL), ["h2", "http/1.1"]);
        assert_eq!(numbers(view, &tls::KEY_SHARE_GROUP), [0x2A2A, 0x11EC, 0x1D]);
        assert_eq!(numbers(view, &tls::KEY_LENGTH), [1, 1216, 32]);
        assert_eq!(kinds(view), []);
    });
    let name = |spec: &FieldSpec, value| spec.value_name.unwrap()(value);
    assert_eq!(name(&tls::KEY_SHARE_GROUP, 0x11EC), Some("X25519MLKEM768"));
    assert_eq!(name(&tls::KEY_SHARE_GROUP, 0x2A2A), Some("Reserved (GREASE)"));
    assert_eq!(name(&tls::CIPHER_SUITE, 0x1A2A), None);
    assert_eq!(name(&tls::CIPHER_SUITE, 0xC02F), Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"));
}

#[test]
fn tls_server_side() {
    let hello = server_hello();
    whole(&Tls, &hello, |view| {
        assert_eq!(numbers(view, &tls::CIPHER_SUITE), [0x1301]);
        assert_eq!(numbers(view, &tls::SUPPORTED_VERSION), [0x0304]);
        assert_eq!(numbers(view, &tls::KEY_SHARE_GROUP), [0x1D]);
        assert_eq!(kinds(view), []);
    });
    cuts(&Tls, &hello);

    // Retry: a fixed random, and a key share that is only a group (RFC 8446, 4.2.8).
    let mut body =
        hex("02 00003a 0303 cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c
        00 1301 00 0012 002b 0002 0304 0033 0002 0017 002c 0002 0000");
    body[3] = u8::try_from(body.len() - 4).unwrap();
    whole(&Tls, &tls_record(22, &body), |view| {
        assert_eq!(numbers(view, &tls::KEY_SHARE_GROUP), [0x17]);
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "Hello Retry Request");
    });
}

#[test]
fn tls_protected_records_are_not_decoded() {
    let ccs = tls_record(20, &[1]);
    // AES-GCM starts with an explicit nonce: it reads as a list of empty messages.
    let finished = tls_record(22, &[&[0; 8][..], &[0x9D; 32]].concat());
    for data in [[&ccs[..], &finished].concat(), finished.clone()] {
        whole(&Tls, &data, |view| {
            assert_eq!(view.find(&tls::MESSAGE).count(), 0);
            assert_eq!(view.find(&tls::HANDSHAKE_OPAQUE).count(), 1);
            assert_eq!(kinds(view), []);
        });
    }
    // Two bytes that could be an alert in clear, but the cipher is on.
    for alert in [tls_record(21, &[0x31; 26]), [&ccs[..], &tls_record(21, &[1, 0])].concat()] {
        whole(&Tls, &alert, |view| {
            assert_eq!(view.find(&tls::ALERT_DESCRIPTION).count(), 0);
            assert!(info(view).ends_with("Encrypted Alert"));
        });
    }
    let application = tls_record(23, &[0x16, 3, 3, 0, 0]).repeat(3);
    whole(&Tls, &application, |view| {
        assert_eq!(view.find(&tls::APP_DATA).count(), 3);
        assert_eq!(info(view), "Application Data");
    });
}

#[test]
fn tls_damaged_records() {
    // The list of cipher suites exceeds the message, which is complete.
    let mut data = hex(RFC8448_CLIENT_HELLO);
    data[44] = 0xFF;
    whole(&Tls, &data, |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::UnexpectedEnd { .. }]));
    });
    assert_eq!(tls::client_hello_sni(&data), None);
    whole(&Tls, &[23, 3, 3, 0x48, 1, 0], |view| {
        let kind = DiagnosticKind::InvalidLength { declared: 18_433, min: 0, max: 18_432 };
        assert_eq!(kinds(view), [kind]);
    });
    for data in [&b""[..], b"\x16", b"GET / HTTP/1.1", &server_hello(), &tls_record(22, &[1])] {
        assert_eq!(tls::client_hello_sni(data), None);
    }
    assert_eq!(tls::client_hello_sni(&client_hello("example.com")), Some("example.com"));
    for host in ["", "a b", "a\x1bb", "\u{e9}"] {
        assert_eq!(tls::client_hello_sni(&client_hello(host)), None, "{host:?}");
    }
}

#[test]
fn quic_packets_of_the_specifications() {
    use FieldValue::{Bool, Bytes, Unsigned};
    // RFC 9001, A.2: header of an Initial packet of 1200 bytes, and its protected part.
    let mut data = hex("c000000001088394c8f03e5157080000449e7b9aec34");
    data.resize(1200, 0x5A);
    whole(&Quic, &data, |view| {
        assert_fields(
            view,
            &[
                (&quic::PACKET, FieldValue::None, 0, 1200),
                (&quic::HEADER_FORM, Unsigned(1), 0, 1),
                (&quic::FIXED, Bool(true), 0, 1),
                (&quic::TYPE_V1, Unsigned(0), 0, 1),
                (&quic::VERSION, Unsigned(1), 1, 5),
                (&quic::DCID_LENGTH, Unsigned(8), 5, 6),
                (&quic::DCID, Bytes(&data[6..14]), 6, 14),
                (&quic::SCID_LENGTH, Unsigned(0), 14, 15),
                (&quic::TOKEN_LENGTH, Unsigned(0), 15, 16),
                (&quic::LENGTH, Unsigned(1182), 16, 18),
                (&quic::PROTECTED, Bytes(&data[18..]), 18, 1200),
            ],
        );
        assert_eq!(kinds(view), []);
        assert_eq!(info(view), "Initial DCID=8394c8f03e515708");
    });
    cuts(&Quic, &data);

    // Retry packets of RFC 9001, A.4 and RFC 9369, A.4: the types are numbered otherwise.
    let v1 = hex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba");
    let v2 = hex("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6");
    for (data, spec, kind) in [(v1, &quic::TYPE_V1, 3), (v2, &quic::TYPE_V2, 0)] {
        whole(&Quic, &data, |view| {
            assert_eq!(numbers(view, spec), [kind]);
            assert_eq!(values(view, &quic::RETRY_TOKEN), [Bytes(b"token")]);
            assert_eq!(values(view, &quic::RETRY_TAG), [Bytes(&data[20..])]);
            assert_eq!(kinds(view), []);
            assert_eq!(info(view), "Retry");
        });
        cuts(&Quic, &data);
    }
}

#[test]
fn quic_other_packets() {
    // Short header: only the first bits are in clear.
    whole(&Quic, &[0x7F, 1, 2, 3], |view| {
        assert_eq!(values(view, &quic::SPIN), [FieldValue::Bool(true)]);
        let rest = view.dissection().undissected().unwrap();
        assert_eq!((rest.range.start(), rest.reason), (1, OpaqueReason::Encrypted));
    });
    // Unknown version: the invariants hold, up to 255 bytes of connection ID.
    let unknown = [&[0x80, 0xAB, 0, 0, 1, 30][..], &[7; 30], &[0], b"rest"].concat();
    whole(&Quic, &unknown, |view| {
        assert_eq!(values(view, &quic::VERSION_SPECIFIC), [FieldValue::Bytes(b"rest")]);
        assert_eq!(view.find(&quic::TYPE_V1).count(), 0);
        assert_eq!(kinds(view), []);
        assert!(info(view).starts_with("Unknown Version DCID="));
    });
    whole(&Quic, &[0xC0, 0, 0, 0, 1, 21, 0], |view| {
        let kind = DiagnosticKind::InvalidLength { declared: 21, min: 0, max: 20 };
        assert_eq!(kinds(view), [kind]);
    });
    // Version Negotiation, whole and with half a version.
    let versions = [0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x6B, 0x33, 0x43, 0xCF];
    whole(&Quic, &versions, |view| {
        assert_eq!(numbers(view, &quic::SUPPORTED_VERSION), [1, 0x6B33_43CF]);
        assert_eq!(info(view), "Version Negotiation");
    });
    whole(&Quic, &versions[..13], |view| {
        assert_eq!(kinds(view), [DiagnosticKind::UnexpectedEnd { needed: 4, available: 2 }]);
    });
    // A length on eight bytes, far beyond the datagram.
    let huge = [&[0xE0, 0, 0, 0, 1, 0, 0][..], &[0xFF; 8], &[1; 5]].concat();
    whole(&Quic, &huge, |view| {
        assert_eq!(numbers(view, &quic::LENGTH), [(1 << 62) - 1]);
        assert!(matches!(kinds(view)[..], [DiagnosticKind::UnexpectedEnd { .. }]));
    });
    // Zero padding after the last packet.
    let padded = [&[0xE0, 0, 0, 0, 1, 0, 0, 1, 9][..], &[0; 6]].concat();
    whole(&Quic, &padded, |view| {
        assert_eq!(kinds(view), []);
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 6);
    });
}
