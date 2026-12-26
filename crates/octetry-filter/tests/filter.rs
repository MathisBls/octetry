//! Meaning of filters, type by type, and errors.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

mod common;

use common::{ALL_DATA, ALL_LINK, engine, packet, registry, run};
use octetry_core::{Detail, FieldKind, RegistryBuilder};
use octetry_filter::{Filter, FilterErrorKind, MAX_DEPTH, MAX_LENGTH, complete};
use octetry_testkit::{Ipv4Builder, ethernet, tcp, udp};

#[track_caller]
fn check(data: &[u8], link: u16, lost: u32, cases: &[(&str, bool)]) {
    let engine = engine();
    for (source, expected) in cases {
        assert_eq!(run(&engine, source, packet(data, link, lost)), *expected, "{source}");
    }
}

/// On the fake protocol, which has one field of every type.
#[track_caller]
fn all(cases: &[(&str, bool)]) {
    check(ALL_DATA, ALL_LINK, 0, cases);
}

fn syn() -> Vec<u8> {
    let segment = tcp(53123, 443, 0x02, &[2, 4, 5, 0xb4], &[]);
    ethernet(0x0800, &Ipv4Builder::new(6, [192, 168, 1, 10], [93, 184, 216, 34]).build(&segment))
}

fn query() -> Vec<u8> {
    let datagram = udp(53122, 5300, b"abc");
    ethernet(0x0800, &Ipv4Builder::new(17, [192, 168, 1, 10], [1, 1, 1, 1]).build(&datagram))
}

#[test]
fn everyday_filters_on_real_protocols() {
    let cases = [
        ("tcp", true),
        ("TCP", true),
        ("udp", false),
        ("!udp", true),
        ("ip and tcp", true),
        ("tcp.options", true),
        ("ip.options", false),
        ("tcp.port == 443", true),
        ("tcp.port == 53123", true),
        ("tcp.port == 80", false),
        ("tcp.srcport == 443", false),
        ("udp.port == 443", false),
        ("tcp.port in {80, 443, 8000..8100}", true),
        ("tcp.flags.syn", true),
        // Presence, not value: the flag was decoded.
        ("tcp.flags.fin", true),
        ("tcp.flags.syn == 1", true),
        ("tcp.flags.syn == true", true),
        ("tcp.flags.fin == 1", false),
        ("tcp.flags.fin == false", true),
        ("tcp.flags == 0x002", true),
        ("ip.src == 192.168.1.10", true),
        ("ip.addr == 192.168.0.0/16", true),
        ("ip.dst == 192.168.0.0/16", false),
        ("eth.src == 02:00:00:00:00:01", true),
        ("ip.proto == TCP", true),
        ("ip.proto == tcp", true),
        ("ip.proto == \"UDP\"", false),
        ("eth.type == IPv4", true),
        ("tcp.checksum.status == offloaded", true),
        ("tcp.options contains 05:b4", true),
        ("tcp.options contains 05:b5", false),
        ("tcp and ip.ttl > 32 && !(ip.dst == 10.0.0.0/8)", true),
    ];
    check(&syn(), 1, 0, &cases);
}

#[test]
fn precedence_and_grouping() {
    // On this packet: tcp is true, udp and `ip.ttl == 1` are false.
    let cases = [
        ("tcp or udp and udp", true),
        ("(tcp or udp) and udp", false),
        ("udp and udp or tcp", true),
        ("udp and (udp or tcp)", false),
        ("not udp and tcp", true),
        ("not (udp and tcp)", true),
        ("not tcp and udp", false),
        ("not (tcp and udp)", true),
        ("not tcp or tcp", true),
        ("not (tcp or tcp)", false),
        // `not` applies to the whole comparison.
        ("not ip.ttl == 1", true),
        ("!ip.ttl == 1", true),
        ("not not tcp", true),
        ("!!!tcp", false),
        ("tcp && !udp || udp", true),
        ("TCP AND NOT UDP", true),
        ("((((tcp))))", true),
    ];
    check(&syn(), 1, 0, &cases);
}

#[test]
fn not_equal_means_no_occurrence_is_equal() {
    let cases = [
        // Ports are 53123 and 443.
        ("tcp.port != 443", false),
        ("tcp.port != 53123", false),
        ("tcp.port != 80", true),
        ("tcp.port not in {80, 443}", false),
        ("tcp.port not in {80, 81}", true),
        ("ip.addr != 192.168.1.10", false),
        // A field that is absent satisfies neither form, but `not` does.
        ("udp.port != 80", false),
        ("udp.port not in {80}", false),
        ("not udp.port == 80", true),
    ];
    check(&syn(), 1, 0, &cases);
    all(&[
        ("all.group.inner == 10", true),
        ("all.group.inner == 20", true),
        ("all.group.inner != 20", false),
        ("all.group.inner != 30", true),
        ("all.group.inner > 15", true),
        ("all.group.inner < 15", true),
        ("all.group.inner > 20", false),
    ]);
}

#[test]
fn unsigned_numbers() {
    all(&[
        ("all.number == 64", true),
        ("all.number eq 0x40", true),
        ("all.number == 0X40", true),
        ("all.number == 65", false),
        ("all.number != 65", true),
        ("all.number ne 64", false),
        ("all.number > 63", true),
        ("all.number gt 64", false),
        ("all.number >= 64", true),
        ("all.number ge 65", false),
        ("all.number < 65", true),
        ("all.number lt 64", false),
        ("all.number <= 64", true),
        ("all.number le 63", false),
        ("all.number < 0", false),
        ("all.number >= 0", true),
        ("all.number > 18446744073709551615", false),
        ("all.number <= 18446744073709551615", true),
        ("all.number in {1..63, 65}", false),
        ("all.number in {65, 1 .. 64}", true),
        ("all.number in {60..70, 1..62}", true),
        ("all.number IN {64}", true),
    ]);
}

#[test]
fn enumerations() {
    all(&[
        // `Shared` names 1, 2 and 7; the value is 2.
        ("all.level == Shared", true),
        ("all.level == shared", true),
        ("all.level != shared", false),
        ("all.level == 2", true),
        ("all.level == 3", false),
        ("all.level == \"high priority\"", false),
        ("all.level < \"High priority\"", true),
        ("all.level in {None..Last}", true),
        ("all.level in {None, 0x10}", false),
        ("all.level <= last", true),
    ]);
}

#[test]
fn other_scalars() {
    all(&[
        ("all.flag == TRUE", true),
        ("all.flag != 0", true),
        ("all.off == 0", true),
        ("all.off in {1}", false),
        ("all.signed == -5", true),
        ("all.signed < 0", true),
        ("all.signed > -6", true),
        ("all.signed == -0x5", true),
        ("all.signed in {-10..-5}", true),
        ("all.signed >= -9223372036854775808", true),
        ("all.signed > 9223372036854775807", false),
        ("all.port == 8080", true),
        ("all.port in {8000..8100}", true),
        ("all.port <= 65535", true),
        ("all.mac == 02:00:00:00:00:ab", true),
        ("all.mac == 02-00-00-00-00-AB", true),
        ("all.mac == 02:00:00:00:00:ac", false),
        ("all.time == 1700000000.25", true),
        ("all.time == 1700000000", false),
        ("all.time > 1700000000", true),
        ("all.time < 1700000000.250000001", true),
        ("all.before == -1.5", true),
        ("all.before < -1", true),
        ("all.before > -2", true),
    ]);
}

#[test]
fn addresses_and_subnets() {
    all(&[
        ("all.v4 == 192.168.1.10", true),
        ("all.v4 == 192.168.1.0/24", true),
        // The host bits of a subnet are ignored.
        ("all.v4 == 192.168.1.77/24", true),
        ("all.v4 != 192.168.1.0/24", false),
        ("all.v4 == 192.168.2.0/24", false),
        ("all.v4 == 0.0.0.0/0", true),
        ("all.v4 == 192.168.1.10/32", true),
        ("all.v4 == 192.168.1.11/32", false),
        ("all.v4 in {10.0.0.0/8, 192.168.1.5..192.168.1.10}", true),
        ("all.v4 > 192.168.1.9", true),
        ("all.v6 == 2001:db8::1", true),
        ("all.v6 == 2001:DB8:0:0:0:0:0:1", true),
        ("all.v6 == 2001:db8::/32", true),
        ("all.v6 == fe80::/10", false),
        ("all.v6 == ::/0", true),
        ("all.v6 == ::1", false),
        ("all.v6 <= ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
        // An alias over two types: the value selects the fields that suit it.
        ("all.addr == 192.168.1.10", true),
        ("all.addr == 2001:db8::1", true),
        ("all.addr != 2001:db8::1", false),
        ("all.addr != 2001:db8::2", true),
    ]);
}

#[test]
fn text_and_bytes() {
    all(&[
        ("all.text == \"WWW.Example.com\"", true),
        ("all.text == WWW.Example.com", true),
        ("all.text == \"www.example.com\"", false),
        ("all.text != \"x\"", true),
        ("all.text contains \"Example\"", true),
        ("all.text contains example", false),
        ("all.text contains \"WWW.Example.com.\"", false),
        ("all.text in {\"a\", \"WWW.Example.com\"}", true),
        ("all.text == \"\"", false),
        // Text that is not UTF-8.
        (r#"all.raw == "\xff\xfe""#, true),
        (r#"all.raw contains "\xFE""#, true),
        ("all.bytes == 02:04:05:b4", true),
        ("all.bytes == 02-04-05-B4", true),
        ("all.bytes == 0x020405b4", true),
        ("all.bytes == 02:04:05", false),
        ("all.bytes contains 04:05", true),
        ("all.bytes contains 0x05", true),
        ("all.bytes contains 04:04", false),
        (r#"all.bytes contains "\x04\x05""#, true),
        ("all.bytes in {01:02, 02:04:05:b4}", true),
    ]);
}

#[test]
fn presence() {
    all(&[
        ("all", true),
        ("all.group", true),
        ("all.group.inner", true),
        ("all.off", true),
        ("all.never", false),
        // Announced by the packet, but could not be read.
        ("all.lost", false),
        ("all.lost != 1", false),
        ("all.addr", true),
        ("tcp", false),
    ]);
}

#[test]
fn shortcuts_for_beginners() {
    let cases = [
        ("192.168.1.10", true),
        ("93.184.216.34", true),
        ("10.0.0.1", false),
        ("93.0.0.0/8", true),
        ("02:00:00:00:00:02", true),
        ("port 443", true),
        ("Port 0x1bb", true),
        ("port 80", false),
        ("port 400..500", true),
        ("port 443 and 192.168.1.10", true),
        ("not port 443", false),
    ];
    check(&syn(), 1, 0, &cases);
    all(&[
        ("2001:db8::1", true),
        ("2001:db8::/32", true),
        ("::1", false),
        ("\"example.COM\"", true),
        ("\"example.org\"", false),
        ("port 8080", true),
    ]);
}

#[test]
fn packet_fields() {
    let data = query();
    let len = data.len();
    let cases = [
        ("frame.number == 7".to_owned(), true),
        ("frame.number in {1..6}".into(), false),
        ("frame.number".into(), true),
        (format!("frame.len == {len}"), true),
        (format!("frame.cap_len == {len}"), true),
        ("malformed or truncated".into(), false),
        ("malformed == 0 and truncated == false".into(), true),
        ("malformed != true".into(), true),
        (String::new(), true),
        (" \t\n".into(), true),
    ];
    let engine = engine();
    for (source, expected) in &cases {
        assert_eq!(run(&engine, source, packet(&data, 1, 0)), *expected, "{source}");
    }
    let wire = format!("truncated and not malformed and frame.len == {}", len + 5);
    let kept = format!("frame.cap_len == {len}");
    for source in [wire, kept] {
        assert!(run(&engine, &source, packet(&data, 1, 5)), "{source}");
    }
    let mut broken = data;
    // IPv4 version and header length.
    broken[14] = 0x65;
    check(&broken, 1, 0, &[("malformed", true), ("malformed == 1", true), ("truncated", false)]);
}

#[test]
fn detail_says_when_the_tree_is_needed() {
    let registry = registry();
    for (source, detail) in [
        ("", Detail::Layers),
        ("tcp and not (udp or malformed)", Detail::Layers),
        ("frame.len > 100", Detail::Layers),
        ("tcp.options", Detail::Fields),
        ("tcp or tcp.port == 1", Detail::Fields),
        ("not port 80", Detail::Fields),
    ] {
        assert_eq!(Filter::compile(source, &registry).unwrap().detail(), detail, "{source}");
    }
}

#[test]
fn filters_are_shareable() {
    fn shareable<T: Send + Sync + Clone + 'static>() {}
    shareable::<Filter>();
}

/// The marked part of the first line is the expected span.
#[track_caller]
fn error(source: &str, carets: &str, message: &str) {
    let error = Filter::compile(source, &registry()).unwrap_err();
    assert_eq!(error.render(source), format!("{source}\n{carets}\n{message}"));
    assert_eq!(error.to_string(), message);
}

#[test]
fn errors_on_names() {
    error("tcp.prot == 443", "^^^^^^^^", "unknown field `tcp.prot`, did you mean `tcp.port`?");
    error(
        "ip && tcp.syn",
        "      ^^^^^^^",
        "unknown field `tcp.syn`, did you mean `tcp.flags.syn`?",
    );
    error(
        "frame.length > 9",
        "^^^^^^^^^^^^",
        "unknown field `frame.length`, did you mean `frame.len`?",
    );
    error(
        "example.org",
        "^^^^^^^^^^^",
        "unknown field `example.org`; to search for text, put it between double quotes",
    );
}

#[test]
fn errors_on_types() {
    const PORT: &str = "invalid value for `tcp.port`, expected a port from 0 to 65535";
    error("tcp.port == abc", "            ^^^", PORT);
    error("tcp.port == 65536", "            ^^^^^", PORT);
    error("tcp.port == -1", "            ^^", PORT);
    error("tcp.port == \"443\"", "            ^^^^^", PORT);
    error("tcp.port == tcp.dstport", "            ^^^^^^^^^^^", PORT);
    error("tcp.port in {1, 2, x}", "                   ^", PORT);
    error(
        "all.number == 18446744073709551616",
        "              ^^^^^^^^^^^^^^^^^^^^",
        "invalid value for `all.number`, expected a positive number such as 64 or 0x40",
    );
    error(
        "all.level == Shard",
        "             ^^^^^",
        "invalid value for `all.level`, expected a number such as 6 or 0x06, or the name of a \
         value, did you mean `Shared`?",
    );
    const V4: &str = "invalid value for `ip.src`, expected an IPv4 address or subnet such as \
                      192.168.1.10 or 10.0.0.0/8";
    error("ip.src == 1.2.3", "          ^^^^^", V4);
    error("ip.src == 1.2.3.4/33", "          ^^^^^^^^^^", V4);
    error("ip.src == ::1", "          ^^^", V4);
    error(
        "tcp.flags.syn == 2",
        "                 ^",
        "invalid value for `tcp.flags.syn`, expected `true`, `false`, 1 or 0",
    );
    error(
        "all.text == tcp.port",
        "            ^^^^^^^^",
        "invalid value for `all.text`, expected text between double quotes",
    );
    error(
        "all.bytes contains ab",
        "                   ^^",
        "invalid value for `all.bytes`, expected bytes such as 02:04:05:b4 or 0x020405b4, or text \
         between double quotes",
    );
    let alone = "has no value to compare: write";
    error("tcp == 443", "    ^^", &format!("`tcp` {alone} `tcp` alone to test its presence"));
    error(
        "all.group > 1",
        "          ^",
        &format!("`all.group` {alone} `all.group` alone to test its presence"),
    );
}

#[test]
fn errors_on_operators() {
    let port = "`contains` does not apply to `tcp.port`, which is a port";
    error("tcp.port contains 44", "         ^^^^^^^^", port);
    let flag = "`>` does not apply to `tcp.flags.syn`, which is true or false";
    error("tcp.flags.syn gt 0", "              ^^", flag);
    let text = "`<=` does not apply to `all.text`, which is a text";
    error("all.text <= \"a\"", "         ^^", text);
    error("ip.src > 10.0.0.0/8", "         ^^^^^^^^^^", "a single value is needed here");
    error("all.level > Shared", "            ^^^^^^", "a single value is needed here");
    error("tcp.port in {9..1}", "             ^^^^", "this range starts after its end");
    error(
        "all.text in {a..b}",
        "             ^^^^",
        "ranges apply to numbers, addresses and times only",
    );
    error(
        "all.text contains \"\"",
        "                  ^^",
        "an empty text is contained in everything",
    );
    error(
        "443 == tcp.port",
        "^^^",
        "a number alone is ambiguous: write `port 443`, or a field such as `frame.number == 443`",
    );
    error(
        "10.0.0.1 == ip.src",
        "^^^^^^^^",
        "the field goes on the left of a comparison, the value on the right",
    );
}

#[test]
fn errors_on_syntax() {
    const OPERAND: &str = "expected a protocol, a field, an address or `(`, found";
    const VALUE: &str = "expected a value, found";
    const LIST: &str = "expected `{` and a list of values, such as {80, 443, 8000..8100}, found";
    error("tcp and", "       ^", &format!("{OPERAND} the end of the filter"));
    error("and tcp", "^^^", &format!("{OPERAND} `and`"));
    error("()", " ^", &format!("{OPERAND} `)`"));
    error("not", "   ^", &format!("{OPERAND} the end of the filter"));
    error("(tcp", "    ^", "expected `and`, `or` or `)`, found the end of the filter");
    let end = "expected `and`, `or` or the end of the filter, found";
    error("tcp)", "   ^", &format!("{end} `)`"));
    error("tcp udp", "    ^^^", &format!("{end} `udp`"));
    error("tcp \"a\"", "    ^^^", &format!("{end} a quoted text"));
    error("tcp.port ==", "           ^", &format!("{VALUE} the end of the filter"));
    error("tcp.port in {}", "             ^", &format!("{VALUE} `}}`"));
    error("tcp.port in {1,}", "               ^", &format!("{VALUE} `}}`"));
    error("tcp.port in 80", "            ^^", &format!("{LIST} `80`"));
    error("tcp.port in {80 443}", "                ^^^", "expected `,`, `..` or `}`, found `443`");
    error("tcp = 1", "    ^", "unexpected character '=', write `==` to compare");
    error("tcp & ip", "    ^", "unexpected character '&', write `&&` or `and`");
    error("é == 1", "^", "unexpected character 'é'");
    error("tcp.é", "    ^", "unexpected character 'é'");
    error("ip || \"abc", "      ^^^^", "this text has no closing quote");
    let escape =
        r#"unknown escape sequence, expected \" \\ \n \r \t or \x and two hexadecimal digits"#;
    error(r#""a\q""#, "  ^^", escape);
    error(r#""\x4g""#, " ^^^^", escape);
    error(r#""\xé""#, " ^^^", escape);
}

#[test]
fn length_and_depth_are_bounded() {
    let registry = registry();
    let nested = |depth| format!("{}tcp{}", "(".repeat(depth), ")".repeat(depth));
    assert!(Filter::compile(&nested(MAX_DEPTH), &registry).is_ok());
    let error = Filter::compile(&nested(MAX_DEPTH + 1), &registry).unwrap_err();
    assert_eq!(error.kind(), &FilterErrorKind::TooDeep { max: MAX_DEPTH });
    assert_eq!(error.span(), MAX_DEPTH..MAX_DEPTH + 1);
    // Depth is about nesting, not about the number of groups.
    assert!(Filter::compile(&vec!["(tcp)"; 200].join("or"), &registry).is_ok());

    let long = format!("{:<MAX_LENGTH$}", "tcp");
    assert!(Filter::compile(&long, &registry).is_ok());
    let error = Filter::compile(&(long + " "), &registry).unwrap_err();
    let len = MAX_LENGTH + 1;
    assert_eq!(error.kind(), &FilterErrorKind::TooLong { len, max: MAX_LENGTH });
    let negations = format!("{}tcp", "!".repeat(MAX_LENGTH - 3));
    assert!(Filter::compile(&negations, &registry).is_ok());
}

#[test]
fn shortcuts_need_a_field_to_search() {
    let nothing = RegistryBuilder::default().build();
    for source in ["\"a\"", "10.0.0.1", "::1", "02:00:00:00:00:01", "port 1"] {
        let error = Filter::compile(source, &nothing).unwrap_err();
        assert!(matches!(error.kind(), FilterErrorKind::NothingToSearch { .. }), "{source}");
        assert_eq!(error.span(), 0..source.len());
    }
    assert!(Filter::compile("frame.len > 1", &nothing).is_ok());
}

#[test]
fn rendering_neutralizes_control_characters() {
    let source = "tcp\t\u{1b}[31m";
    let error = Filter::compile(source, &registry()).unwrap_err();
    assert_eq!(error.render(source), "tcp  [31m\n    ^\nunexpected character '\\u{1b}'");
}

#[test]
fn completion() {
    let registry = registry();
    let names =
        |prefix| complete(prefix, &registry).into_iter().map(|s| s.name).collect::<Vec<_>>();
    assert_eq!(names("tcp.p"), ["tcp.port"]);
    assert_eq!(names("TCP.CHECK"), ["tcp.checksum", "tcp.checksum.status"]);
    assert_eq!(names("frame."), ["frame.cap_len", "frame.len", "frame.number"]);
    assert_eq!(names("mal"), ["malformed"]);
    assert_eq!(names("nothing"), Vec::<&str>::new());
    assert_eq!(names("é"), Vec::<&str>::new());

    let port = &complete("tcp.port", &registry)[0];
    assert_eq!(port.label, "Source Port or Destination Port");
    assert_eq!(port.kind, FieldKind::Port);

    // Every suggestion is a valid filter, and each appears once.
    let every = names("");
    assert!(every.windows(2).all(|pair| pair[0] < pair[1]));
    for name in every {
        assert!(Filter::compile(name, &registry).is_ok(), "{name}");
    }
}
