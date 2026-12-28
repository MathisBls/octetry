//! Compressed contents of HTTP (RFC 9110, 8.4.1; RFC 7932; RFC 8878).

use brotli_decompressor::Decompressor;
use flate2::read::{MultiGzDecoder, ZlibDecoder};
use ruzstd::decoding::StreamingDecoder;
use std::io::Read;

/// Decompresses a content, up to `max` bytes. If its end is missing or damaged, what comes
/// before is given. `None` if the compression is not known, or if nothing can be read.
pub fn decompress(encoding: &str, data: &[u8], max: usize) -> Option<Vec<u8>> {
    match encoding.to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => collect(MultiGzDecoder::new(data), max),
        "deflate" => collect(ZlibDecoder::new(data), max),
        "br" => collect(Decompressor::new(data, 4096), max),
        "zstd" => collect(StreamingDecoder::new(data).ok()?, max),
        _ => None,
    }
}

fn collect(source: impl Read, max: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    // On error, `read_to_end` keeps what it read before.
    let _ = source.take(max.try_into().ok()?).read_to_end(&mut out);
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "octetry octetry octetry ", compressed by zlib, brotli and zstd through other programs.
    #[test]
    fn known_compressions_are_read() {
        let text = b"octetry octetry octetry ".as_slice();
        for (encoding, data) in SAMPLES {
            assert_eq!(decompress(encoding, data, 1000).as_deref(), Some(text), "{encoding}");
            assert_eq!(decompress(encoding, data, 7).as_deref(), Some(&text[..7]), "{encoding}");
            assert_eq!(decompress(encoding, &[], 1000), None);
        }
        assert_eq!(decompress("aes128gcm", text, 1000), None);
        // The end was not captured.
        let (_, gzip) = SAMPLES[0];
        assert!(decompress("gzip", &gzip[..gzip.len() - 8], 1000).is_some());
    }

    const SAMPLES: [(&str, &[u8]); 4] = [
        (
            "gzip",
            &[
                0x1f, 0x8b, 0x8, 0x0, 0x0, 0x0, 0x0, 0x0, 0x2, 0xa, 0xcb, 0x4f, 0x2e, 0x49, 0x2d,
                0x29, 0xaa, 0x54, 0xc8, 0x47, 0xa3, 0x1, 0x78, 0x10, 0x13, 0x2b, 0x18, 0x0, 0x0,
                0x0,
            ],
        ),
        (
            "deflate",
            &[
                0x78, 0x9c, 0xcb, 0x4f, 0x2e, 0x49, 0x2d, 0x29, 0xaa, 0x54, 0xc8, 0x47, 0xa3, 0x1,
                0x79, 0x4a, 0x9, 0x7f,
            ],
        ),
        (
            "br",
            &[
                0x1b, 0x17, 0x0, 0xf8, 0x5, 0x3c, 0x64, 0xa9, 0xca, 0xdd, 0x64, 0x9b, 0xbd, 0x8,
                0x7d, 0xc2, 0x1, 0xd6, 0x84, 0x5d,
            ],
        ),
        (
            "zstd",
            &[
                0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x18, 0x75, 0x0, 0x0, 0x40, 0x6f, 0x63, 0x74, 0x65,
                0x74, 0x72, 0x79, 0x20, 0x1, 0x0, 0x43, 0xa, 0x17,
            ],
        ),
    ];
}
