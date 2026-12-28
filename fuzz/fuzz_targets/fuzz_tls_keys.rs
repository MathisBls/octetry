#![no_main]
//! Decrypts altered exchanges with their real keys: the input is combined with a recorded one,
//! since random bytes never pass the first messages.

use octetry_content::{KeyLog, Side, decrypt};
use std::sync::LazyLock;

struct Recorded {
    keys: KeyLog,
    client: Vec<u8>,
    server: Vec<u8>,
}

fn load(text: &str) -> Recorded {
    let digit = |b: u8| char::from(b).to_digit(16).unwrap_or(0) as u8;
    let side = |mark| -> Vec<u8> {
        let lines = text.lines().filter_map(|line| line.strip_prefix(mark));
        lines
            .flat_map(|hex| hex.as_bytes().chunks(2).map(|b| digit(b[0]) << 4 | digit(b[1])))
            .collect()
    };
    Recorded { keys: KeyLog::parse(text.as_bytes()), client: side("> "), server: side("< ") }
}

static RECORDED: LazyLock<[Recorded; 4]> = LazyLock::new(|| {
    [
        load(include_str!("../../crates/octetry-content/tests/data/tls13-http2.txt")),
        load(include_str!("../../crates/octetry-content/tests/data/rfc8448-early-data.txt")),
        load(include_str!("../../crates/octetry-content/tests/data/tls13-key-update-chacha.txt")),
        load(include_str!("../../crates/octetry-content/tests/data/tls12-aes128.txt")),
    ]
});

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let [which, changes @ ..] = data else { return };
    let recorded = &RECORDED[usize::from(which % 4)];
    let mut bytes = [recorded.client.clone(), recorded.server.clone()];
    for change in changes.chunks_exact(4) {
        let side = &mut bytes[usize::from(change[0] % 2)];
        let at = usize::from(u16::from_be_bytes([change[1], change[2]])) % side.len();
        side[at] = change[3];
    }
    let [client, server] = bytes.map(|bytes| {
        let mut side = Side::default();
        side.push(1, &bytes);
        side
    });
    let _ = decrypt(&recorded.keys, &client, &server);
    let _ = decrypt(&KeyLog::parse(data), &client, &server);
});
