//! The command as a user runs it.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_testkit::{Ipv4Builder, Pcap, Pcapng, ethernet, fixtures, tcp, udp};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Output, Stdio},
};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures");

fn octetry() -> Command {
    Command::new(env!("CARGO_BIN_EXE_octetry"))
}

fn read(fixture: &str) -> (i32, Vec<String>, String) {
    let output = octetry().args(["read", &format!("{FIXTURES}/{fixture}")]).output().unwrap();
    split(output)
}

fn split(output: Output) -> (i32, Vec<String>, String) {
    let stdout = String::from_utf8(output.stdout).unwrap();
    // Column padding is not what these tests are about.
    let lines = stdout.lines().map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "));
    (output.status.code().unwrap(), lines.collect(), String::from_utf8(output.stderr).unwrap())
}

#[test]
fn sample_output_is_exact() {
    let (code, lines, stderr) = read("sample.pcap");
    assert_eq!(code, 0);
    assert_eq!(
        lines,
        [
            "No. Time Source Destination Protocol Length Info",
            "1 0.000000 192.168.1.10 1.1.1.1 DNS 74 Query TXT fixture.octets",
            &format!(
                "2 0.003421 1.1.1.1 192.168.1.10 DNS 142 Response TXT fixture.octets → {}",
                "x".repeat(55)
            ),
            "3 0.014820 192.168.1.10 93.184.216.34 TCP 66 53123 → 443 SYN",
            "4 0.026107 93.184.216.34 192.168.1.10 TCP 66 443 → 53123 SYN ACK",
            "5 0.026190 192.168.1.10 93.184.216.34 TCP 54 53123 → 443 ACK",
            "6 0.026544 192.168.1.10 93.184.216.34 TCP 61 53123 → 443 PSH ACK Len=7",
        ]
    );
    assert_eq!(stderr.trim(), "6 packets, 0 malformed, 0 truncated");
}

#[test]
fn file_variants_print_the_same_packets() {
    let (_, sample, _) = read("sample.pcap");
    assert_eq!(read("big_endian.pcap").1, sample);
    assert_eq!(read("big_endian.pcapng").1, sample);
    let (_, nanos, _) = read("nanoseconds.pcap");
    assert!(nanos[2].starts_with("2 0.003421000 1.1.1.1"), "{}", nanos[2]);
    assert_eq!(read("big_endian_nanoseconds.pcap").1, nanos);
}

#[test]
fn pcapng_interfaces_have_their_own_time_unit_and_link_type() {
    let (code, lines, stderr) = read("interfaces.pcapng");
    assert_eq!((code, lines.len()), (0, 5), "{stderr}");
    assert_eq!(lines[1], "1 0.000000000 192.168.1.10 1.1.1.1 DNS 74 Query TXT fixture.octets");
    // Same packets without their 14-byte Ethernet header.
    assert!(lines[2].starts_with("2 0.499999999 "), "{}", lines[2]);
    assert!(lines[2].contains(" 60 "), "{}", lines[2]);
    assert!(lines[3].starts_with("3 0.999999999 "), "{}", lines[3]);
    assert_eq!(lines[4], "4 1.999999999 192.168.1.10 93.184.216.34 TCP 66 53123 → 443 SYN");
}

#[test]
fn recoverable_problems_do_not_stop_the_analysis() {
    let (code, lines, stderr) = read("malformed.pcap");
    assert_eq!((code, lines.len()), (0, 9));
    assert!(lines[1].ends_with("[malformed IPv4: invalid version 6]"), "{}", lines[1]);
    assert!(lines[8].ends_with("53123 → 443 SYN"), "{}", lines[8]);
    assert_eq!(stderr.trim(), "8 packets, 6 malformed, 0 truncated");

    let (code, _, stderr) = read("snaplen.pcap");
    assert_eq!(code, 0);
    assert_eq!(stderr.trim(), "4 packets, 0 malformed, 4 truncated");

    let (code, lines, stderr) = read("fragments.pcap");
    assert_eq!(code, 0);
    assert!(lines[2].contains(" IPv4 538 UDP (17) fragment, offset 504"), "{}", lines[2]);
    assert_eq!(stderr.trim(), "2 packets, 0 malformed, 0 truncated");
}

#[test]
fn network_protocols_are_summarized() {
    let (code, lines, stderr) = read("network.pcap");
    assert_eq!(code, 0);
    assert_eq!(
        lines[1..],
        [
            "1 0.000000 02:00:00:00:00:01 02:00:00:00:00:02 ARP 60 Who has 192.168.1.1? Tell 192.168.1.10",
            "2 0.001000 02:00:00:00:00:01 02:00:00:00:00:02 ARP 60 192.168.1.1 is at 02:00:00:00:00:02",
            "3 0.002000 02:00:00:00:00:01 02:00:00:00:00:02 ARP 60 Announcement for 192.168.1.10",
            "4 0.003000 192.168.1.10 192.168.1.1 ICMP 53 Echo request id=0x1234 seq=1",
            "5 0.004000 192.168.1.1 192.168.1.10 ICMP 57 Echo reply id=0x1234 seq=1",
            "6 0.005000 93.184.216.34 192.168.1.10 ICMP 78 Destination unreachable (port unreachable) for UDP 192.168.1.10:53122 → 93.184.216.34:53",
            "7 0.006000 192.168.1.1 192.168.1.10 ICMP 70 Time exceeded (time to live expired in transit) for UDP 192.168.1.10:53122 → 93.184.216.34:53",
            "8 0.007000 192.168.1.1 192.168.1.10 ICMP 70 Destination unreachable (fragmentation needed), MTU 1400 for TCP 192.168.1.10:53123 → 93.184.216.34:443",
            "9 0.008000 192.168.1.1 192.168.1.10 ICMP 70 Redirect (for the host) to 192.168.1.254 for TCP 192.168.1.10:53123 → 93.184.216.34:443",
            "10 0.009000 192.168.1.10 93.184.216.34 UDP 59 4000 → 5000",
            "11 0.010000 192.168.1.10 224.0.0.22 IGMP 46 Version 2 membership report, group 224.0.0.252",
            "12 0.011000 192.168.1.10 93.184.216.34 TCP 78 53123 → 443 SYN",
            "13 0.012000 192.168.1.10 93.184.216.34 TCP 54 53123 → 443 SYN [TCP: checksum is 0xbeef, expected 0xe83d]",
            "14 0.013000 192.168.1.10 93.184.216.34 TCP 58 1 → 2 SYN [malformed TCP: MSS option length is 3 bytes, expected 4]",
            "15 0.014000 fe80::1 ff02::2 ICMPv6 70 Router solicitation",
            "16 0.015000 fe80::2 ff02::1 ICMPv6 142 Router advertisement, prefix 2001:db8::/64",
            "17 0.016000 fe80::1 ff02::2 ICMPv6 86 Neighbor solicitation: who has fe80::2?",
            "18 0.017000 fe80::2 fe80::1 ICMPv6 86 Neighbor advertisement: fe80::2 is at 02:00:00:00:00:02",
            "19 0.018000 2001:db8::10 2001:db8::20 ICMPv6 69 Echo request id=0x1234 seq=2",
            "20 0.019000 fe80::2 2001:db8::10 ICMPv6 118 Packet too big, MTU 1280 for TCP [2001:db8::10]:53123 → [2001:db8::20]:443",
            "21 0.020000 fe80::2 2001:db8::10 ICMPv6 158 Redirect: use fe80::2 for 2001:db8::20",
            "22 0.021000 fe80::1 ff02::16 ICMPv6 90 Multicast listener report v2",
            "23 0.022000 2001:db8::10 2001:db8::20 TCP 113 53123 → 443 PSH ACK Len=7",
            "24 0.023000 2001:db8::10 2001:db8::30 TCP 145 53123 → 443 PSH ACK Len=7",
            "25 0.024000 2001:db8::10 2001:db8::20 UDP 566 4000 → 5000",
            "26 0.025000 2001:db8::10 2001:db8::20 IPv6 566 UDP (17) fragment, offset 504, id 0xcafe0001",
        ]
    );
    assert_eq!(stderr.trim(), "26 packets, 1 malformed, 0 truncated");
    for fixture in ["raw_ip.pcap", "loopback.pcap", "linux_cooked.pcap", "linux_cooked_v2.pcap"] {
        let (_, lines, stderr) = read(fixture);
        assert!(lines[1].ends_with("Echo request id=0x1234 seq=1"), "{}", lines[1]);
        assert!(lines[2].ends_with("Echo request id=0x1234 seq=2"), "{}", lines[2]);
        assert_eq!(stderr.trim(), "2 packets, 0 malformed, 0 truncated");
    }
}

/// Every message names the length that is wrong.
#[test]
fn malformed_packets_are_explained() {
    let (_, lines, _) = read("malformed.pcap");
    for (line, expected) in [
        (1, "[malformed IPv4: invalid version 6]"),
        (2, "[malformed IPv4: header length is 16 bytes, expected at least 20]"),
        (3, "[malformed IPv4: total length is 255 bytes, only 60 available]"),
        (4, "[malformed UDP: datagram length is 4 bytes, expected at least 8]"),
        (5, "[malformed TCP: header length is 12 bytes, expected at least 20]"),
        (6, "[IPv4: checksum is 0x31fc, expected 0x3103]"),
        (7, "[malformed Ethernet: packet ends too early: 6 bytes needed, 4 left]"),
    ] {
        assert!(lines[line].ends_with(expected), "{}", lines[line]);
    }
}

#[test]
fn unsupported_link_type_is_stated() {
    let (code, lines, _) = read("unsupported_link_type.pcap");
    assert_eq!(code, 0);
    assert_eq!(lines[1], "1 0.000000 - - - 52 [unsupported link type 147]");
}

#[test]
fn exit_codes_separate_damage_from_refusal() {
    let (code, lines, stderr) = read("cut_file.pcap");
    assert_eq!((code, lines.len()), (3, 7));
    assert!(stderr.contains("error: capture is damaged, stopping after 6 packets"), "{stderr}");

    let (code, _, stderr) = read("does_not_exist.pcap");
    assert_eq!(code, 1);
    assert!(stderr.starts_with("error: cannot open "), "{stderr}");
    let (code, lines, stderr) = read("README.md");
    assert_eq!((code, lines.len()), (1, 0));
    assert!(stderr.contains("not a supported capture file"), "{stderr}");
    assert_eq!(octetry().output().unwrap().status.code(), Some(2));
}

#[test]
fn packet_size_limit_is_configurable() {
    let path = format!("{FIXTURES}/sample.pcap");
    let output = octetry().args(["read", "--max-packet-size", "100", &path]).output().unwrap();
    let (code, lines, stderr) = split(output);
    assert_eq!((code, lines.len()), (3, 2));
    assert!(stderr.contains("announces 142 bytes, above the limit of 100"), "{stderr}");
}

/// Proves streaming: a line comes out while the input is still open.
#[test]
fn standard_input_is_processed_as_it_arrives() {
    let mut child = octetry()
        .args(["read", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (_, sample) = fixtures().swap_remove(0);
    let first = 24 + 16 + 74;
    stdin.write_all(&sample[..first]).unwrap();
    stdin.flush().unwrap();
    assert!(lines.next().unwrap().unwrap().contains("Info"));
    assert!(lines.next().unwrap().unwrap().contains("Query TXT fixture.octets"));
    stdin.write_all(&sample[first..]).unwrap();
    drop(stdin);
    assert_eq!(lines.count(), 5);
    assert!(child.wait().unwrap().success());
}

#[test]
fn a_closed_output_is_not_an_error() {
    let frame = [0u8; 60];
    let file = (0..5000).fold(Pcap::new(false, false, 96, 1), |f, _| f.packet(0, 0, &frame));
    let mut child = octetry()
        .args(["read", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    // The child may stop reading before everything is written.
    let _ = child.stdin.take().unwrap().write_all(&file.finish());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{}", String::from_utf8_lossy(&output.stderr));
}

fn run(args: &[&str]) -> (i32, String, String) {
    let output = octetry().current_dir(FIXTURES).args(args).output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (output.status.code().unwrap(), text(output.stdout), text(output.stderr))
}

#[test]
fn filters_select_packets_and_explain_mistakes() {
    let (code, out, summary) = run(&["read", "demo.pcap", "-f", "dns"]);
    assert_eq!((code, out.lines().count()), (0, 7));
    // Time still counts from the start of the capture.
    assert!(out.lines().nth(1).unwrap().contains("0.086600"));
    assert!(summary.contains("6 packets"));
    let (code, out, error) = run(&["read", "demo.pcap", "-f", "tcp.prot == 1"]);
    assert_eq!((code, out.as_str()), (2, ""));
    assert!(error.contains("did you mean `tcp.port`?"), "{error}");
}

#[test]
fn json_and_fields_are_for_programs() {
    let args = ["read", "demo.pcap", "-f", "dns", "--json", "--fields", "dns.qry.name"];
    let (_, out, _) = run(&args);
    let lines: Vec<serde_json::Value> =
        out.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    assert_eq!(lines.len(), 6);
    assert_eq!(lines[0]["number"], 8);
    assert_eq!(lines[0]["timestamp"], "1780000000.086600000");
    assert_eq!(lines[0]["fields"]["dns.qry.name"][0], "www.example.com");
    assert_eq!(lines[0]["layers"], serde_json::json!(["eth", "ip", "udp", "dns"]));

    let (_, out, _) = run(&["read", "demo.pcap", "-f", "http", "--fields", "ip.src,tcp.port"]);
    let expected = "ip.src\ttcp.port\n192.168.1.10\t53200,80\n203.0.113.80\t80,53200\n";
    assert_eq!(out, expected);
    let (code, _, error) = run(&["read", "demo.pcap", "--fields", "nope"]);
    assert_eq!(code, 2);
    assert!(error.contains("unknown field `nope`"));
}

#[test]
fn one_packet_is_explained() {
    let (code, out, _) = run(&["show", "demo.pcap", "61", "--hex"]);
    assert_eq!(code, 0);
    for part in ["datagram length is 4 bytes", "User Datagram Protocol", "udp.length", "=21.5"] {
        assert!(out.contains(part), "{part}: {out}");
    }
    let (_, french, _) = run(&["show", "demo.pcap", "8", "--lang", "fr"]);
    assert!(french.contains("www.example.com"));
    let (code, _, error) = run(&["show", "demo.pcap", "71"]);
    assert_eq!(code, 1);
    assert!(error.contains("no packet 71"));
}

#[test]
fn conversations_can_be_followed() {
    let (_, out, _) = run(&["conversations", "demo.pcap"]);
    let line = out.lines().find(|line| line.contains("203.0.113.80:80")).unwrap();
    assert!(line.contains(" 3 ") && line.ends_with("closed"), "{line}");
    let (_, out, _) = run(&["stream", "demo.pcap", "3"]);
    let request = out.find("GET / HTTP/1.1").unwrap();
    assert!(request < out.find("HTTP/1.1 200 OK").unwrap());
    // The segment sent twice is shown once.
    assert!(out.contains("5290 bytes"), "{out}");
    // Encrypted data goes to the terminal as hexadecimal.
    let (_, out, _) = run(&["stream", "demo.pcap", "5"]);
    assert!(out.contains("000000  16 03"));
    assert!(!out.contains('\u{3}'));
    assert_eq!(run(&["stream", "demo.pcap", "99"]).0, 1);
}

#[test]
fn encrypted_conversations_are_read_with_their_keys() {
    let (code, out, _) = run(&["stream", "https.pcap", "0"]);
    assert_eq!(code, 0);
    assert!(out.contains("encrypted with TLS") && !out.contains("example.test/first"), "{out}");
    let (code, out, _) = run(&["stream", "https.pcap", "0", "--keys", "https-keys.txt"]);
    assert_eq!(code, 0);
    let position = |text: &str| out.find(text).unwrap_or_else(|| panic!("{text}: {out}"));
    assert!(position("GET https://example.test/first") < position("user-agent: octetry-test"));
    assert!(position("GET https://example.test/second") < position("part 0 of 1"));
    assert!(position("part 1 of 3") < position("decrypted with the keys"));
    assert!(!out.contains("could not be read"));
    // A file without keys is a mistake to report.
    let (code, _, error) = run(&["stream", "https.pcap", "0", "--keys", "README.md"]);
    assert_eq!(code, 1);
    assert!(error.contains("has no key"), "{error}");
}

#[test]
fn packets_can_be_saved_but_never_over_a_file() {
    for extension in ["pcap", "pcapng"] {
        let name = format!("octetry-cli-{}.{extension}", std::process::id());
        let path = std::env::temp_dir().join(name);
        let path = path.to_str().unwrap();
        let (code, out, error) = run(&["read", "demo.pcap", "-f", "dns", "-w", path]);
        assert_eq!((code, out.as_str()), (0, ""), "{error}");
        let (_, copy, _) = run(&["read", path, "--fields", "dns.id,ip.src"]);
        let (_, original, _) =
            run(&["read", "demo.pcap", "-f", "dns", "--fields", "dns.id,ip.src"]);
        assert_eq!(copy, original);
        assert_eq!(run(&["read", "demo.pcap", "-w", path]).0, 1);
        assert_eq!(run(&["read", path, "--fields", "dns.id,ip.src"]).1, original);
        std::fs::remove_file(path).unwrap();
    }
}

/// Runs with a capture on standard input.
fn run_on(file: &[u8], args: &[&str]) -> (i32, String, String) {
    let mut child = octetry()
        .current_dir(FIXTURES)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The child may stop reading before everything is written.
    let _ = child.stdin.take().unwrap().write_all(file);
    let output = child.wait_with_output().unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (output.status.code().unwrap(), text(output.stdout), text(output.stderr))
}

fn temporary(name: &str) -> String {
    let path = std::env::temp_dir().join(format!("octetry-cli-{}-{name}", std::process::id()));
    path.to_str().unwrap().to_owned()
}

#[test]
fn hostile_payloads_cannot_imitate_the_output() {
    let stream = |payload: &[u8]| {
        let datagram = Ipv4Builder::new(17, [10, 0, 0, 1], [10, 0, 0, 2]);
        let frame = ethernet(0x0800, &datagram.build(&udp(4000, 5000, payload)));
        let file = Pcap::new(false, false, 65535, 1).packet(0, 0, &frame).finish();
        let (code, out, error) = run_on(&file, &["stream", "-", "0"]);
        assert_eq!(code, 0, "{error}");
        out
    };
    const HEADER: &str = "10.0.0.2:5000 → 10.0.0.1:4000  packet 2, 4 bytes";
    let out = stream(format!("hello\r\n\r\n{HEADER}\n\u{202e}yes\n").as_bytes());
    let expected = format!("│ hello\n│ \n│ {HEADER}\n│ \\u{{202e}}yes\n\n");
    assert!(out.ends_with(&expected), "{out}");
    // Alone, a carriage return would overwrite the mark.
    let out = stream(format!("hello\r{HEADER}").as_bytes());
    assert!(out.contains("000000  68 65 6c 6c 6f 0d") && !out.contains('\r'), "{out}");
}

#[test]
fn json_has_no_unsafe_character() {
    let request = "GET /\u{202e}\u{9f}\u{7f}é HTTP/1.1\r\nHost: a\r\n\r\n";
    let segment = tcp(50000, 80, 0x18, &[], request.as_bytes());
    let frame =
        ethernet(0x0800, &Ipv4Builder::new(6, [10, 0, 0, 1], [10, 0, 0, 2]).build(&segment));
    let file = Pcap::new(false, false, 65535, 1).packet(0, 0, &frame).finish();
    let (code, out, error) =
        run_on(&file, &["read", "-", "--json", "--fields", "http.request.uri"]);
    assert_eq!(code, 0, "{error}");
    assert!(out.contains(r"/\u202e\u009f\u007fé"), "{out}");
    assert!(!out.trim_end().contains(['\u{202e}', '\u{9f}', '\u{7f}']), "{out}");
    let line: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(line["fields"]["http.request.uri"][0], "/\u{202e}\u{9f}\u{7f}é");
}

#[test]
fn a_time_the_format_cannot_hold_does_not_prevent_saving() {
    // The offset of the interface puts its packets before 1970.
    let offset = (-10i64).to_be_bytes();
    let file = Pcapng::new(true)
        .interface(1, 0, &[(14, &offset)])
        .interface(1, 0, &[])
        .packet(0, 0, &[1; 20])
        .packet(1, 5_000_000, &[2; 20])
        .finish();
    let path = temporary("times.pcapng");
    let (code, _, error) = run_on(&file, &["read", "-", "-w", &path]);
    assert_eq!(code, 0, "{error}");
    assert!(error.contains("warning: 1 packet had a time this format cannot hold"), "{error}");
    let (_, out, _) = run(&["read", &path, "--json"]);
    std::fs::remove_file(&path).unwrap();
    assert!(out.contains(r#""timestamp":"0.000000000""#), "{out}");
    assert!(out.contains(r#""timestamp":"5.000000000""#), "{out}");
}

/// A pcap file has a single link type, and this capture has two.
#[test]
fn a_failed_save_leaves_no_partial_file() {
    let path = temporary("partial.pcap");
    let (code, _, error) = run(&["read", "interfaces.pcapng", "-w", &path]);
    assert_eq!(code, 1);
    assert!(error.contains("cannot save packets: link type"), "{error}");
    assert!(!std::path::Path::new(&path).exists());

    // Except from a pipe, which cannot be read again.
    let capture = std::fs::read(format!("{FIXTURES}/interfaces.pcapng")).unwrap();
    let (code, _, error) = run_on(&capture, &["read", "-", "-w", &path]);
    assert_eq!(code, 1);
    assert!(error.contains("is incomplete"), "{error}");
    let (code, out, _) = run(&["read", &path]);
    std::fs::remove_file(&path).unwrap();
    assert_eq!((code, out.lines().count()), (0, 2));

    // A file that was already there is not ours to delete.
    std::fs::write(&path, "kept").unwrap();
    assert_eq!(run(&["read", "interfaces.pcapng", "-w", &path]).0, 1);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "kept");
    std::fs::remove_file(&path).unwrap();
}
