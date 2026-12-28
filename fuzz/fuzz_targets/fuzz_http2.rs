#![no_main]
//! Frames, compressed headers and compressed contents of HTTP/2.

use octetry_content::{Side, read_http2};

const MAX: usize = 1 << 16;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut client = Side::default();
    client.push(1, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    client.push(2, data);
    let mut server = Side::default();
    server.push(3, data);
    let http = read_http2(&client, &server);
    for message in http.client.iter().chain(&http.server) {
        assert!(message.body.len() <= data.len());
        assert!(message.decompressed(MAX).is_none_or(|body| body.len() <= MAX));
    }
    for encoding in ["gzip", "deflate", "br", "zstd"] {
        assert!(
            octetry_content::decompress(encoding, data, MAX).is_none_or(|out| out.len() <= MAX)
        );
    }
});
