#![no_main]

use octetry_capfile::{PcapReader, ReaderOptions};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let options = ReaderOptions { max_packet_len: 4096 };
    let Ok(mut reader) = PcapReader::with_options(data, options) else { return };
    let mut packets = 0;
    while let Ok(Some(packet)) = reader.next_packet() {
        assert!(packet.data.len() <= 4096);
        packets += 1;
        assert!(packets <= data.len() / 16, "more records than the input can hold");
    }
    assert!(reader.position() <= data.len() as u64);
});
