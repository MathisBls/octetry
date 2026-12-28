//! Exchanges recorded with OpenSSL, and the traces of RFC 8448. See `data/make.py`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_content::{
    Decrypted, KeyLog, Obstacle, Piece, Side, decrypt, is_http2, is_tls, read_http2,
};
use proptest::prelude::*;

const TLS13: &str = include_str!("data/tls13.txt");
const TLS12: &str = include_str!("data/tls12-aes128.txt");
const RETRY: &str = include_str!("data/rfc8448-retry.txt");
const UPDATE: &str = include_str!("data/tls13-key-update-aes128.txt");
const HTTP2: &str = include_str!("data/tls13-http2.txt");

fn bytes(hex: &str) -> Vec<u8> {
    let digits = hex.as_bytes().chunks(2);
    digits.map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap()).collect()
}

/// Client and server; each line is a packet, numbered from 1.
fn sides(record: &str) -> (Side, Side) {
    let mut sides = (Side::default(), Side::default());
    let lines = record.lines().filter(|line| line.starts_with(['<', '>']));
    for (packet, line) in (1..).zip(lines) {
        let side = if line.starts_with('>') { &mut sides.0 } else { &mut sides.1 };
        side.push(packet, &bytes(&line[2..]));
    }
    sides
}

fn open(record: &str) -> Result<Decrypted, Obstacle> {
    let (client, server) = sides(record);
    assert!(is_tls(client.bytes()));
    decrypt(&KeyLog::parse(record.as_bytes()), &client, &server)
}

fn joined(pieces: &[Piece]) -> Vec<u8> {
    pieces.iter().flat_map(|piece| piece.data.clone()).collect()
}

fn text(pieces: &[Piece]) -> String {
    String::from_utf8(joined(pieces)).unwrap()
}

#[test]
fn every_supported_suite_is_read() {
    let records = [
        TLS13,
        TLS12,
        include_str!("data/tls12-aes256.txt"),
        include_str!("data/tls12-chacha20.txt"),
    ];
    let request = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let response =
        format!("HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n{}", "octetry ".repeat(2500));
    for record in records {
        let data = open(record).unwrap();
        assert_eq!(text(&data.client), request);
        assert_eq!(text(&data.server), response);
        assert!(!data.incomplete);
        assert!(data.server.windows(2).all(|pair| pair[0].packet <= pair[1].packet));
        assert!(data.server[0].packet > data.client[0].packet);
    }
}

#[test]
fn new_keys_are_followed() {
    for record in [UPDATE, include_str!("data/tls13-key-update-chacha.txt")] {
        let data = open(record).unwrap();
        assert_eq!(text(&data.client).replace('\r', ""), "before\nafter\nagain\nlast\nend\n");
        assert_eq!(text(&data.server).replace('\r', ""), "erofeb\nretfa\nniaga\ntsal\ndne\n");
        assert!(!data.incomplete);
    }
}

/// RFC 8448, sections 3 to 5.
#[test]
fn traces_of_the_specification() {
    let fifty: Vec<u8> = (0..50).collect();
    let simple = open(include_str!("data/rfc8448-simple.txt")).unwrap();
    assert_eq!((joined(&simple.client), joined(&simple.server)), (fifty.clone(), fifty.clone()));
    let early = open(include_str!("data/rfc8448-early-data.txt")).unwrap();
    assert_eq!(joined(&early.client), [b"ABCDEF".as_slice(), &fifty].concat());
    assert_eq!(joined(&early.server), fifty);
    assert!(!early.incomplete);
    let retry = open(RETRY).unwrap();
    assert_eq!((joined(&retry.client), joined(&retry.server)), (vec![], vec![]));
    assert!(!retry.incomplete);
}

#[test]
fn http2_is_read_inside_tls() {
    let data = open(HTTP2).unwrap();
    let mut sides = (Side::default(), Side::default());
    data.client.iter().for_each(|piece| sides.0.push(piece.packet, &piece.data));
    data.server.iter().for_each(|piece| sides.1.push(piece.packet, &piece.data));
    assert!(is_http2(sides.0.bytes()));
    let http = read_http2(&sides.0, &sides.1);
    assert!(!http.incomplete);
    let paths: Vec<_> = http.client.iter().map(|m| m.header(":path").unwrap()).collect();
    assert_eq!(paths, [b"/first".as_slice(), b"/second"]);
    assert_eq!(http.client[1].header("user-agent"), Some(b"octetry-test".as_slice()));
    for (message, stream) in http.server.iter().zip([1, 3]) {
        assert_eq!((message.stream, message.complete), (stream, true));
        let body = format!("part 0 of {stream}\npart 1 of {stream}\n");
        assert_eq!(message.body, body.as_bytes());
    }
}

#[test]
fn obstacles_are_named() {
    let cbc = include_str!("data/tls12-cbc.txt");
    assert_eq!(open(cbc), Err(Obstacle::Cipher(0xC027)));
    let (client, server) = sides(TLS13);
    assert_eq!(decrypt(&KeyLog::default(), &client, &server), Err(Obstacle::NoKeys));
    let keys = KeyLog::parse(TLS13.as_bytes());
    assert_eq!(decrypt(&keys, &client, &Side::default()), Err(Obstacle::NoHandshake));
    assert_eq!(decrypt(&keys, &server, &client), Err(Obstacle::NoHandshake));
    // Keys of the right size for the right connection, but altered.
    for record in [TLS12, TLS13] {
        let altered = |line: &str| match line.rsplit_once(' ') {
            Some((start, key)) if !line.starts_with(['<', '>']) => {
                format!("{start} {}", key.chars().rev().collect::<String>())
            }
            _ => line.to_owned(),
        };
        let record = record.lines().map(altered).collect::<Vec<_>>().join("\n");
        assert_eq!(open(&record), Err(Obstacle::WrongKeys));
    }
}

/// Some programs only write the last secrets.
#[test]
fn handshake_secrets_are_not_required() {
    let kept: Vec<_> = TLS13.lines().filter(|line| !line.contains("HANDSHAKE")).collect();
    let data = open(&kept.join("\n")).unwrap();
    assert!(text(&data.client).starts_with("GET /"));
    assert!(text(&data.server).ends_with("octetry "));
}

#[test]
fn a_hole_stops_the_reading_and_is_reported() {
    let (client, server) = sides(TLS13);
    let mut cut = Side::default();
    cut.push(1, &server.bytes()[..server.bytes().len() / 2]);
    cut.gap();
    cut.push(9, b"ignored");
    let data = decrypt(&KeyLog::parse(TLS13.as_bytes()), &client, &cut).unwrap();
    assert!(data.incomplete);
    assert!(text(&data.server).starts_with("HTTP/1.1 200 OK"));
}

proptest! {
    /// Whatever is altered, nothing panics, and what is given was authenticated.
    #[test]
    fn altered_bytes_are_never_shown(
        which in 0..5usize, from_server: bool, position: prop::sample::Index, flip in 1..=255u8,
    ) {
        let record = [TLS13, TLS12, RETRY, UPDATE, HTTP2][which];
        let keys = KeyLog::parse(record.as_bytes());
        let (client, server) = sides(record);
        let whole = decrypt(&keys, &client, &server).unwrap();
        let mut bytes = if from_server { server.bytes() } else { client.bytes() }.to_vec();
        let position = position.index(bytes.len());
        bytes[position] ^= flip;
        let mut altered = Side::default();
        altered.push(1, &bytes);
        let sides = if from_server { [&client, &altered] } else { [&altered, &server] };
        if let Ok(data) = decrypt(&keys, sides[0], sides[1]) {
            prop_assert!(joined(&whole.client).starts_with(&joined(&data.client)));
            prop_assert!(joined(&whole.server).starts_with(&joined(&data.server)));
        }
    }

    #[test]
    fn any_bytes_are_accepted(
        client in prop::collection::vec(any::<u8>(), 0..300),
        server in prop::collection::vec(any::<u8>(), 0..300),
        log in prop::collection::vec(any::<u8>(), 0..200),
    ) {
        let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        let mut sides = [Side::default(), Side::default()];
        sides[0].push(1, &[preface, client].concat());
        sides[1].push(2, &server);
        let _ = read_http2(&sides[0], &sides[1]);
        let _ = decrypt(&KeyLog::parse(&log), &sides[0], &sides[1]);
    }
}
