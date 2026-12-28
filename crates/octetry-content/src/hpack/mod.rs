//! Compressed headers of HTTP/2 (RFC 7541).

mod tables;

use crate::{bytes::Reader, http2::Header};
use std::collections::VecDeque;
use tables::{HUFFMAN, STATIC};

/// Overhead counted for each entry of the dynamic table (RFC 7541, 4.1).
const ENTRY_COST: usize = 32;
/// Largest dynamic table accepted, whatever the peers agreed on.
const MAX_TABLE: usize = 1 << 20;

/// Decoder of one direction. Its state depends on every block before.
pub(crate) struct Decoder {
    dynamic: VecDeque<Header>,
    size: usize,
    max_size: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self { dynamic: VecDeque::new(), size: 0, max_size: 4096 }
    }
}

impl Decoder {
    /// Decodes a block. A few bytes can stand for long headers: at most `budget` bytes are
    /// produced, and it is decreased. `None` if the block is invalid or too large.
    pub fn decode(&mut self, block: &[u8], budget: &mut usize) -> Option<Vec<Header>> {
        let mut input = Reader(block);
        let mut headers = Vec::new();
        while let Some(&first) = input.0.first() {
            let header = match first {
                0x80.. => self.entry(integer(&mut input, 7)?)?,
                0x40.. => {
                    let header = self.literal(&mut input, 6)?;
                    self.insert(header.clone());
                    header
                }
                0x20.. => {
                    let size = integer(&mut input, 5)?;
                    if size > MAX_TABLE {
                        return None;
                    }
                    self.max_size = size;
                    self.evict();
                    continue;
                }
                _ => self.literal(&mut input, 4)?,
            };
            *budget = budget.checked_sub(cost(&header))?;
            headers.push(header);
        }
        Some(headers)
    }

    fn entry(&self, index: usize) -> Option<Header> {
        let index = index.checked_sub(1)?;
        if let Some((name, value)) = STATIC.get(index) {
            return Some(Header { name: (*name).into(), value: (*value).into() });
        }
        self.dynamic.get(index - STATIC.len()).cloned()
    }

    fn literal(&self, input: &mut Reader<'_>, prefix: u32) -> Option<Header> {
        let index = integer(input, prefix)?;
        let name = if index == 0 { string(input)? } else { self.entry(index)?.name };
        Some(Header { name, value: string(input)? })
    }

    fn insert(&mut self, header: Header) {
        self.size += cost(&header);
        self.dynamic.push_front(header);
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.max_size
            && let Some(old) = self.dynamic.pop_back()
        {
            self.size -= cost(&old);
        }
    }
}

fn cost(header: &Header) -> usize {
    header.name.len() + header.value.len() + ENTRY_COST
}

/// Integer whose first bits share a byte with something else (RFC 7541, 5.1).
fn integer(input: &mut Reader<'_>, prefix: u32) -> Option<usize> {
    let mask = (1u8 << prefix) - 1;
    let first = input.u8()? & mask;
    let mut value = usize::from(first);
    if first < mask {
        return Some(value);
    }
    // Four bytes are enough for any size accepted here.
    for shift in [0, 7, 14, 21] {
        let byte = input.u8()?;
        value = value.checked_add(usize::from(byte & 0x7F) << shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

fn string(input: &mut Reader<'_>) -> Option<Vec<u8>> {
    let compressed = input.0.first()? & 0x80 != 0;
    let len = integer(input, 7)?;
    let bytes = input.take(len)?;
    if compressed { huffman(bytes) } else { Some(bytes.to_vec()) }
}

fn huffman(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len() * 8 / 5);
    let mut rest = bytes.iter();
    // Bits not decoded yet, aligned to the left, and their count.
    let (mut window, mut count) = (0u64, 0u32);
    loop {
        while count <= 56
            && let Some(&byte) = rest.next()
        {
            window |= u64::from(byte) << (56 - count);
            count += 8;
        }
        // The end is filled with ones, as the encoder does.
        let filled = window | u64::MAX.checked_shr(count).unwrap_or(0);
        let next = u32::try_from(filled >> 32).ok()?;
        let index = HUFFMAN.partition_point(|(code, ..)| *code <= next).checked_sub(1)?;
        let &(code, len, byte) = HUFFMAN.get(index)?;
        let len = u32::from(len);
        let fits = (next ^ code).leading_zeros() >= len;
        if fits && len <= count {
            out.push(byte);
            window <<= len;
            count -= len;
        } else {
            // Only a padding of less than a byte, all ones, may remain (RFC 7541, 5.2).
            return (count < 8 && filled == u64::MAX).then_some(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(decoder: &mut Decoder, block: &str) -> Vec<String> {
        let digits: Vec<u8> = block.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        let bytes: Vec<u8> = digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let headers = decoder.decode(&bytes, &mut 10_000).unwrap();
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        headers.iter().map(|h| format!("{}: {}", text(&h.name), text(&h.value))).collect()
    }

    /// RFC 7541, C.4: three requests on one connection, with Huffman codes.
    #[test]
    fn requests_of_the_specification() {
        let decoder = &mut Decoder::default();
        let first = decode(decoder, "828684418cf1e3c2e5f23a6ba0ab90f4ff");
        assert_eq!(
            first,
            [":method: GET", ":scheme: http", ":path: /", ":authority: www.example.com"]
        );
        let second = decode(decoder, "828684be5886a8eb10649cbf");
        assert_eq!(second[3..], [":authority: www.example.com", "cache-control: no-cache"]);
        let third = decode(decoder, "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf");
        assert_eq!(third[1..3], [":scheme: https", ":path: /index.html"]);
        assert_eq!(third[4], "custom-key: custom-value");
        assert_eq!(decoder.size, 164);
    }

    /// RFC 7541, C.6: the table is limited to 256 bytes, so that entries leave it.
    #[test]
    fn responses_of_the_specification() {
        let decoder = &mut Decoder { max_size: 256, ..Decoder::default() };
        let first = decode(
            decoder,
            "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff
             6e919d29ad171863c78f0b97c8e9ae82ae43d3",
        );
        assert_eq!(first[0], ":status: 302");
        assert_eq!(first[2], "date: Mon, 21 Oct 2013 20:13:21 GMT");
        assert_eq!(first[3], "location: https://www.example.com");
        assert_eq!(decode(decoder, "4883640effc1c0bf")[0], ":status: 307");
        let third = decode(
            decoder,
            "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7
             b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
        );
        assert_eq!(third[0], ":status: 200");
        assert_eq!(third[4], "content-encoding: gzip");
        assert_eq!(
            third[5],
            "set-cookie: foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"
        );
        assert_eq!(decoder.size, 215);
    }

    #[test]
    fn invalid_blocks_are_refused() {
        let blocks: [&[u8]; 6] = [
            &[0x80],
            &[0xC0],
            &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F],
            &[0x3F, 0xE1, 0xFF, 0xFF, 0x03],
            // A whole byte of padding, then the end-of-string code.
            &[0x40, 0x81, 0xFF, 0x00],
            &[0x40, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00],
        ];
        for block in blocks {
            assert!(Decoder::default().decode(block, &mut 10_000).is_none(), "{block:x?}");
        }
        // One byte per header, but each of them counts.
        assert!(Decoder::default().decode(&[0x82; 100], &mut 1_000).is_none());
    }

    #[test]
    fn every_byte_has_its_code() {
        let mut bits = String::new();
        let mut expected = Vec::new();
        for (code, len, byte) in HUFFMAN {
            bits.push_str(&format!("{code:032b}")[..len.into()]);
            expected.push(byte);
        }
        while !bits.len().is_multiple_of(8) {
            bits.push('1');
        }
        let bytes: Vec<u8> = bits
            .as_bytes()
            .chunks(8)
            .map(|byte| u8::from_str_radix(std::str::from_utf8(byte).unwrap(), 2).unwrap())
            .collect();
        assert_eq!(huffman(&bytes), Some(expected));
    }
}
