//! Index, random access and writers.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_capfile::{
    CaptureIndex, CaptureReader, PacketSource, PcapWriter, PcapngWriter, ReadError, ReaderOptions,
    TimestampPrecision, WriteError,
};
use octetry_core::{CapturedPacket, LinkType, PacketMetadata, Timestamp};
use octetry_testkit::{Pcap, Pcapng, fixtures};
use proptest::prelude::*;
use std::io::{self, Cursor, Write};

type Packets = Vec<(PacketMetadata, Vec<u8>)>;

/// Reads until the end or the first error, as a graphical interface would.
fn index(file: &[u8], max_packet_len: u32) -> Option<(CaptureIndex, Packets)> {
    let options = ReaderOptions { max_packet_len };
    let mut reader = CaptureReader::with_options(file, options).ok()?;
    let (mut index, mut packets) = (CaptureIndex::default(), Vec::new());
    while let Ok(Some(packet)) = reader.next_packet() {
        let metadata = packet.metadata;
        packets.push((metadata, packet.data.to_vec()));
        index.push(metadata, reader.location().unwrap());
    }
    assert!(reader.position() <= file.len() as u64);
    Some((index, packets))
}

fn assert_random_access(file: &[u8], index: &CaptureIndex, packets: &Packets) {
    assert_eq!(index.len(), packets.len());
    let mut source = PacketSource::new(Cursor::new(file));
    let mut buffer = Vec::new();
    for (position, (metadata, data)) in packets.iter().enumerate().rev() {
        let packet = source.read(index, position, &mut buffer).unwrap().unwrap();
        assert_eq!((packet.metadata, packet.data), (*metadata, data.as_slice()));
    }
    assert!(source.read(index, packets.len(), &mut buffer).unwrap().is_none());
}

fn packet(
    link_type: u16,
    secs: i64,
    nanos: u32,
    original_len: u32,
    data: &[u8],
) -> CapturedPacket<'_> {
    let timestamp = Timestamp { secs, nanos };
    let link_type = LinkType(link_type);
    CapturedPacket {
        metadata: PacketMetadata { number: 1, timestamp, original_len, link_type },
        data,
    }
}

#[test]
fn every_fixture_can_be_read_at_random() {
    for (name, file) in fixtures() {
        let (index, packets) = index(&file, 262_144).unwrap();
        assert!(!index.is_empty(), "{name}");
        assert_random_access(&file, &index, &packets);
    }
}

#[test]
fn simple_packets_can_be_read_at_random() {
    let file = Pcapng::new(true).interface(1, 0, &[]).simple_packet(3, &[1, 2, 3]).finish();
    let (index, packets) = index(&file, 100).unwrap();
    assert_eq!(packets[0].1, [1, 2, 3]);
    assert_random_access(&file, &index, &packets);
}

#[test]
fn a_changed_file_is_an_error() {
    let file = Pcap::new(false, false, 96, 1).packet(1, 2, &[7; 10]).packet(3, 4, &[8; 5]).finish();
    let (index, _) = index(&file, 100).unwrap();
    let mut buffer = Vec::new();
    let mut read = |file: &[u8], position| {
        PacketSource::new(Cursor::new(file)).read(&index, position, &mut buffer).map(|_| ())
    };
    for cut in 0..file.len() {
        let error = read(&file[..cut], 1).unwrap_err();
        assert!(matches!(error, ReadError::FileChanged { offset: 66 }), "cut {cut}");
    }
    // Another capture whose packets happen to be at the same place.
    let other =
        Pcap::new(false, false, 96, 1).packet(1, 9, &[7; 10]).packet(3, 5, &[8; 5]).finish();
    assert!(matches!(read(&other, 0), Err(ReadError::FileChanged { offset: 40 })));
    assert!(matches!(read(&other, 1), Err(ReadError::FileChanged { offset: 66 })));
    // Growing is normal while a capture is running.
    assert!(read(&[&file[..], &[0; 50]].concat(), 1).is_ok());
}

#[test]
fn written_bytes_are_exact() {
    let packet = packet(1, 5, 7, 9, b"abc");
    let mut writer = PcapWriter::with_snaplen(Vec::new(), LinkType::ETHERNET, 0x1234).unwrap();
    writer.write_packet(packet).unwrap();
    #[rustfmt::skip]
    let expected = [
        0x4D, 0x3C, 0xB2, 0xA1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x34, 0x12, 0, 0, 1, 0, 0, 0,
        5, 0, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0, b'a', b'b', b'c',
    ];
    assert_eq!(writer.into_inner().unwrap(), expected);

    let mut writer = PcapngWriter::new(Vec::new()).unwrap();
    writer.write_packet(packet).unwrap();
    // 5_000_000_007 is 0x1_2A05_F207.
    #[rustfmt::skip]
    let expected = [
        0x0A, 0x0D, 0x0D, 0x0A, 28, 0, 0, 0, 0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 28, 0, 0, 0,
        1, 0, 0, 0, 32, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0,
        6, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x07, 0xF2, 0x05, 0x2A,
        3, 0, 0, 0, 9, 0, 0, 0, b'a', b'b', b'c', 0, 36, 0, 0, 0,
    ];
    assert_eq!(writer.into_inner().unwrap(), expected);
}

#[test]
fn a_refused_packet_leaves_the_file_intact() {
    let mut pcap = PcapWriter::with_snaplen(Vec::new(), LinkType::ETHERNET, 4).unwrap();
    let mut pcapng = PcapngWriter::new(Vec::new()).unwrap();
    let error = pcap.write_packet(packet(1, 0, 0, 5, &[0; 5])).unwrap_err();
    assert!(matches!(error, WriteError::PacketTooLarge { len: 5, limit: 4 }));
    let error = pcap.write_packet(packet(2, 0, 0, 0, &[])).unwrap_err();
    assert!(matches!(error, WriteError::LinkType { expected: LinkType(1), found: LinkType(2) }));
    for (secs, nanos) in [(-1, 0), (1 << 32, 0), (0, 1_000_000_000)] {
        let error = pcap.write_packet(packet(1, secs, nanos, 0, &[])).unwrap_err();
        assert!(matches!(error, WriteError::Timestamp(_)));
    }
    let error = pcapng.write_packet(packet(1, 0, 1_000_000_000, 0, &[])).unwrap_err();
    assert!(matches!(error, WriteError::Timestamp(_)));
    pcap.flush().unwrap();
    pcapng.flush().unwrap();
    assert_eq!(pcap.into_inner().unwrap().len(), 24);
    assert_eq!(pcapng.into_inner().unwrap().len(), 28);
}

#[test]
fn the_latest_times_survive() {
    let mut writer = PcapngWriter::new(Vec::new()).unwrap();
    let latest = packet(1, 18_446_744_073, 709_551_615, 0, &[]);
    writer.write_packet(latest).unwrap();
    let (_, packets) = index(&writer.into_inner().unwrap(), 0).unwrap();
    assert_eq!(packets, [(latest.metadata, vec![])]);
}

#[test]
fn times_out_of_range_become_the_nearest_one() {
    let (first, last) = ((0, 0), (18_446_744_073, 709_551_615));
    let cases = [
        ((-1, 999_999_999), first),
        ((i64::MIN, 0), first),
        ((18_446_744_073, 709_551_616), last),
        ((i64::MAX, 999_999_999), last),
        // In range: not counted.
        (first, first),
        (last, last),
    ];
    let mut writer = PcapngWriter::new(Vec::new()).unwrap();
    for ((secs, nanos), _) in cases {
        writer.write_packet(packet(1, secs, nanos, 3, b"abc")).unwrap();
    }
    assert_eq!(writer.clamped(), 4);
    let (_, packets) = index(&writer.into_inner().unwrap(), 10).unwrap();
    let times: Vec<_> = packets
        .iter()
        .map(|(metadata, _)| (metadata.timestamp.secs, metadata.timestamp.nanos))
        .collect();
    assert_eq!(times, cases.map(|(_, written)| written));
    assert!(packets.iter().all(|(_, data)| data == b"abc"));
}

#[test]
fn sink_errors_are_reported() {
    struct Full;
    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::StorageFull.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = PcapWriter::new(Full, LinkType::ETHERNET).unwrap();
    assert!(matches!(writer.flush(), Err(WriteError::Io(_))));
    assert!(matches!(PcapngWriter::new(Full).unwrap().into_inner(), Err(WriteError::Io(_))));
}

fn contents() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..80)
}

proptest! {
    #[test]
    fn written_files_read_back_the_same(
        packets in proptest::collection::vec(
            (0..3u16, any::<u32>(), 0..1_000_000_000u32, any::<u32>(), contents()), 0..12),
    ) {
        let mut pcap = PcapWriter::new(Vec::new(), LinkType(0)).unwrap();
        let mut pcapng = PcapngWriter::new(Vec::new()).unwrap();
        let (mut in_pcap, mut in_pcapng) = (Vec::new(), Vec::new());
        for (link_type, secs, nanos, original_len, data) in &packets {
            let mut packet = packet(*link_type, i64::from(*secs), *nanos, *original_len, data);
            pcapng.write_packet(packet).unwrap();
            packet.metadata.number = in_pcapng.len() as u64 + 1;
            in_pcapng.push((packet.metadata, data.clone()));
            if *link_type == 0 {
                pcap.write_packet(packet).unwrap();
                packet.metadata.number = in_pcap.len() as u64 + 1;
                in_pcap.push((packet.metadata, data.clone()));
            }
        }
        let files = [(pcap.into_inner().unwrap(), in_pcap), (pcapng.into_inner().unwrap(), in_pcapng)];
        for (file, expected) in files {
            let (index, found) = index(&file, 80).unwrap();
            prop_assert_eq!(&found, &expected);
            assert_random_access(&file, &index, &found);
            let reader = CaptureReader::new(&file[..]).unwrap();
            if !expected.is_empty() {
                prop_assert_eq!(reader.precision(), TimestampPrecision::Nanos);
            }
        }
    }

    /// Damages a valid file, so that most cases go past its first blocks.
    #[test]
    fn damaged_files_never_panic_and_always_end(
        big in any::<bool>(),
        resolution in any::<u8>(),
        offset in any::<i64>(),
        times in proptest::collection::vec(any::<u64>(), 1..6),
        damage in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 0..4),
        garbage in contents(),
    ) {
        let file = Pcapng::new(big)
            .interface(1, 0, &[(9, &[resolution]), (14, &offset.to_be_bytes())]);
        let mut file = times
            .iter()
            .fold(file, |file, time| file.packet(0, *time, &[1; 7]).simple_packet(3, &[2; 3]))
            .finish();
        file.extend(garbage);
        for (at, value) in damage {
            let at = at.index(file.len());
            file[at] = value;
        }
        if let Some((index, packets)) = index(&file, 128) {
            // The smallest packet block takes 16 bytes.
            prop_assert!(packets.len() <= file.len() / 16);
            for (metadata, data) in &packets {
                prop_assert!(data.len() <= 128);
                prop_assert!(metadata.timestamp.nanos < 1_000_000_000);
            }
            assert_random_access(&file, &index, &packets);
        }
    }
}
