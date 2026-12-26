#![no_main]

use octetry_capfile::{CaptureIndex, CaptureReader, PacketSource, ReaderOptions};
use std::io::Cursor;

// Half of the inputs start with a valid section header and interface.
const PREFIX: [u8; 48] = [
    0x0A, 0x0D, 0x0D, 0x0A, 28, 0, 0, 0, 0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 28, 0, 0, 0, 1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0,
    0,
];

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let Some((mode, data)) = input.split_first() else { return };
    let file = if mode & 1 == 0 { data.to_vec() } else { [&PREFIX, data].concat() };

    let options = ReaderOptions { max_packet_len: 4096 };
    let Ok(mut reader) = CaptureReader::with_options(file.as_slice(), options) else { return };
    let mut source = PacketSource::new(Cursor::new(&file));
    let (mut index, mut buffer) = (CaptureIndex::default(), Vec::new());
    while let Ok(Some(packet)) = reader.next_packet() {
        assert!(packet.data.len() <= 4096);
        let (metadata, data) = (packet.metadata, packet.data.to_vec());
        assert!(metadata.timestamp.nanos < 1_000_000_000);
        index.push(metadata, reader.location().expect("a packet was returned"));
        assert!(index.len() <= file.len() / 16, "more packets than the input can hold");
        let again = source.read(&index, index.len() - 1, &mut buffer);
        let again = again.expect("same file").expect("just pushed");
        assert_eq!((again.metadata, again.data), (metadata, data.as_slice()));
    }
    assert!(reader.position() <= file.len() as u64);
});
