//! Differential test against tshark, used as an external oracle.
//!
//! Ignored by default, because tshark is optional. When it is requested
//! (`cargo test -p octetry-cli --test tshark -- --ignored`), a missing tshark is a
//! failure, so that CI cannot skip the comparison silently.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, reason = "test code")]

use octetry_capfile::CaptureReader;
use octetry_core::{Detail, Dissection, Engine, FieldSpec, FieldValue, ResourceLimits};
use octetry_protocols::{default_registry, ethernet, ipv4, tcp, udp};
use serde_json::Value;
use std::{
    fs::File,
    io::Write,
    process::{Command, Stdio},
};

/// Fields whose meaning is the same on both sides.
static FIELDS: [&FieldSpec; 16] = [
    &ethernet::DESTINATION,
    &ethernet::SOURCE,
    &ethernet::ETHERTYPE,
    &ipv4::HEADER_LENGTH,
    &ipv4::TOTAL_LENGTH,
    &ipv4::TTL,
    &ipv4::PROTOCOL,
    &ipv4::SOURCE,
    &ipv4::DESTINATION,
    &tcp::SOURCE_PORT,
    &tcp::DESTINATION_PORT,
    &tcp::FLAGS,
    &tcp::PAYLOAD_LENGTH,
    &udp::SOURCE_PORT,
    &udp::DESTINATION_PORT,
    &udp::LENGTH,
];

/// Numbers are compared as numbers: tshark prints some in hexadecimal.
fn normalize(text: &str) -> String {
    let number = match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => text.parse().ok(),
    };
    number.map_or_else(|| text.to_lowercase(), |n: u64| n.to_string())
}

fn ours(value: FieldValue<'_>) -> String {
    match value {
        FieldValue::Unsigned(v) => v.to_string(),
        FieldValue::Ipv4(v) => v.to_string(),
        FieldValue::Mac(v) => v.map(|b| format!("{b:02x}")).join(":"),
        other => panic!("unexpected {other:?}"),
    }
}

fn compare(fixture: &str) {
    let path = format!("{}/../../fixtures/{fixture}", env!("CARGO_MANIFEST_DIR"));
    let mut command = Command::new("tshark");
    // Reassembly is not implemented here, so it is disabled there.
    command.args(["-n", "-o", "ip.defragment:FALSE", "-T", "json", "-r", "-"]);
    for field in FIELDS {
        command.args(["-e", field.name]);
    }
    // Through standard input: some systems forbid tshark to open files in a home directory.
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("tshark must be installed to run this test");
    let (mut input, capture) = (child.stdin.take().unwrap(), std::fs::read(&path).unwrap());
    // A write error means that tshark stopped early: its own message is more useful.
    let writer = std::thread::spawn(move || drop(input.write_all(&capture)));
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let packets: Vec<Value> = serde_json::from_slice(&output.stdout).unwrap();

    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut reader = CaptureReader::new(File::open(&path).unwrap()).unwrap();
    let mut dissection = Dissection::default();
    let mut count = 0;
    while let Some(packet) = reader.next_packet().unwrap() {
        let view = engine.dissect(packet, Detail::Fields, &mut dissection);
        let layers = packets.get(count).unwrap().pointer("/_source/layers");
        for field in FIELDS {
            let theirs: Vec<String> = layers
                .and_then(|l| l.get(field.name)?.as_array())
                .into_iter()
                .flatten()
                .map(|v| normalize(v.as_str().unwrap()))
                .collect();
            let ours: Vec<String> = view.find(field).map(|f| ours(f.value())).collect();
            assert_eq!(ours, theirs, "{fixture}, packet {}, {}", count + 1, field.name);
        }
        count += 1;
    }
    assert_eq!(count, packets.len(), "{fixture}");
}

#[test]
#[ignore = "requires tshark"]
fn well_formed_fixtures_match_tshark() {
    for fixture in
        ["sample.pcap", "big_endian_nanoseconds.pcap", "fragments.pcap", "big_endian.pcapng"]
    {
        compare(fixture);
    }
}
