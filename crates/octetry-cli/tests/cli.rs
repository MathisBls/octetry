//! The command as a user runs it.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_testkit::{Pcap, fixtures};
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
            "1 0.000000 192.168.1.10 1.1.1.1 UDP 74 53122 → 53",
            "2 0.003421 1.1.1.1 192.168.1.10 UDP 142 53 → 53122",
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
    let (_, nanos, _) = read("nanoseconds.pcap");
    assert!(nanos[2].starts_with("2 0.003421000 1.1.1.1"), "{}", nanos[2]);
    assert_eq!(read("big_endian_nanoseconds.pcap").1, nanos);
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
fn unsupported_link_type_is_stated() {
    let (code, lines, _) = read("unsupported_link_type.pcap");
    assert_eq!(code, 0);
    assert_eq!(lines[1], "1 0.000000 - - - 52 [unsupported link type 101]");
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
    assert!(stderr.contains("not a pcap file"), "{stderr}");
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
    assert!(lines.next().unwrap().unwrap().contains("53122 → 53"));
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
