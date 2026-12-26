//! Behavior of the pcap reader on valid, damaged and hostile files.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_capfile::{ByteOrder, PcapReader, ReadError, ReaderOptions, TimestampPrecision};
use octetry_core::{LinkType, Timestamp};
use octetry_testkit::Pcap;
use proptest::prelude::*;
use std::io::{self, Read};

fn open(bytes: &[u8]) -> Result<PcapReader<&[u8]>, ReadError> {
    PcapReader::new(bytes)
}

fn header_error(bytes: &[u8]) -> ReadError {
    open(bytes).err().unwrap()
}

/// Little-endian header written by hand from the specification, not by the test kit.
const HEADER: [u8; 24] =
    [0xD4, 0xC3, 0xB2, 0xA1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0, 1, 0, 0, 0];

#[test]
fn reads_a_hand_written_file() {
    let mut file = HEADER.to_vec();
    file.extend([5, 0, 0, 0, 7, 0, 0, 0, 3, 0, 0, 0, 9, 0, 0, 0, b'a', b'b', b'c']);
    let mut reader = open(&file).unwrap();
    let header = *reader.header();
    assert_eq!(header.byte_order, ByteOrder::Little);
    assert_eq!(header.precision, TimestampPrecision::Micros);
    assert_eq!((header.snaplen, header.link_type), (65535, LinkType::ETHERNET));
    assert_eq!(header.fcs_len, None);
    assert_eq!(reader.position(), 24);
    let packet = reader.next_packet().unwrap().unwrap();
    assert_eq!(packet.data, b"abc");
    assert_eq!(packet.metadata.original_len, 9);
    assert_eq!(packet.metadata.number, 1);
    assert_eq!(packet.metadata.timestamp, Timestamp { secs: 5, nanos: 7000 });
    assert_eq!(reader.position(), 24 + 16 + 3);
    assert!(reader.next_packet().unwrap().is_none());
    assert!(reader.next_packet().unwrap().is_none());
}

#[test]
fn all_byte_orders_and_precisions_agree() {
    for big in [false, true] {
        for nanos in [false, true] {
            let fraction = if nanos { 123_456_000 } else { 123_456 };
            // A second above i32::MAX must not become negative.
            let secs = 3_000_000_000;
            let file = Pcap::new(big, nanos, 96, 147)
                .packet(secs, fraction, &[1, 2, 3])
                .packet(secs + 1, 0, &[])
                .packet(secs + 2, 0, &[4])
                .finish();
            let mut reader = open(&file).unwrap();
            let expected = if big { ByteOrder::Big } else { ByteOrder::Little };
            assert_eq!(reader.header().byte_order, expected);
            assert_eq!(reader.header().link_type, LinkType(147));
            let first = reader.next_packet().unwrap().unwrap();
            let time = Timestamp { secs: i64::from(secs), nanos: 123_456_000 };
            assert_eq!((first.metadata.timestamp, first.data), (time, &[1, 2, 3][..]));
            // A shorter packet must not expose bytes of the previous one.
            assert_eq!(reader.next_packet().unwrap().unwrap().data, &[] as &[u8]);
            let last = reader.next_packet().unwrap().unwrap();
            assert_eq!((last.metadata.number, last.data), (3, &[4][..]));
            assert!(reader.next_packet().unwrap().is_none());
        }
    }
}

#[test]
fn out_of_range_fraction_is_carried() {
    let file = Pcap::new(false, false, 96, 1).packet(10, 2_500_000, &[]).finish();
    let mut reader = open(&file).unwrap();
    let time = reader.next_packet().unwrap().unwrap().metadata.timestamp;
    assert_eq!(time, Timestamp { secs: 12, nanos: 500_000_000 });
}

#[test]
fn rejects_what_is_not_a_supported_file() {
    for len in 0..24 {
        let error = header_error(&HEADER[..len]);
        assert!(matches!(error, ReadError::TruncatedFileHeader { found } if found == len));
    }
    let patched = |offset: usize, bytes: &[u8]| {
        let mut file = HEADER;
        file[offset..offset + bytes.len()].copy_from_slice(bytes);
        header_error(&file)
    };
    assert!(matches!(patched(0, b"GIF8"), ReadError::UnknownMagic(0x4749_4638)));
    assert!(matches!(patched(0, &[0x0A, 0x0D, 0x0D, 0x0A]), ReadError::UnknownMagic(0x0A0D_0D0A)));
    assert!(matches!(patched(6, &[3]), ReadError::UnsupportedVersion { major: 2, minor: 3 }));
    assert!(matches!(patched(22, &[1]), ReadError::ReservedBits(0x0001_0001)));
    assert!(matches!(patched(23, &[0x08]), ReadError::ReservedBits(_)));
}

#[test]
fn reads_the_fcs_length() {
    let mut file = HEADER;
    file[23] = 0x24;
    let reader = open(&file).unwrap();
    assert_eq!(reader.header().fcs_len, Some(4));
    assert_eq!(reader.header().link_type, LinkType::ETHERNET);
}

#[test]
fn every_cut_yields_what_precedes_it_then_one_error() {
    let file = Pcap::new(false, false, 96, 1).packet(0, 0, &[7; 10]).packet(0, 0, &[8; 5]).finish();
    let second = 24 + 16 + 10;
    for cut in second..file.len() {
        let mut reader = open(&file[..cut]).unwrap();
        assert_eq!(reader.next_packet().unwrap().unwrap().data, &[7; 10]);
        let offset = u64::try_from(second).unwrap();
        match cut - second {
            0 => {}
            found @ 1..16 => {
                let error = reader.next_packet().unwrap_err();
                assert!(matches!(error,
                    ReadError::TruncatedRecordHeader { offset: o, found: f }
                        if o == offset && f == found));
            }
            total => {
                let present = total - 16;
                if present > 0 {
                    let packet = reader.next_packet().unwrap().unwrap();
                    assert_eq!(packet.data, &[8; 5][..present]);
                    assert_eq!(packet.metadata.original_len, 5);
                }
                let error = reader.next_packet().unwrap_err();
                assert!(matches!(error,
                    ReadError::TruncatedRecord { offset: o, expected: 5, found: f }
                        if o == offset && f == present));
            }
        }
        assert!(reader.next_packet().unwrap().is_none(), "cut {cut}");
    }
}

#[test]
fn the_packet_limit_is_inclusive_and_prevents_allocation() {
    let file = Pcap::new(false, false, 96, 1)
        .packet(0, 0, &[1; 8])
        .record(0, 0, u32::MAX, u32::MAX, &[])
        .finish();
    let mut reader =
        PcapReader::with_options(&file[..], ReaderOptions { max_packet_len: 8 }).unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().data.len(), 8);
    let error = reader.next_packet().unwrap_err();
    assert!(matches!(error, ReadError::RecordTooLarge { offset: 48, len: u32::MAX, limit: 8 }));
    assert!(reader.next_packet().unwrap().is_none());
}

/// Endless source that produces records on demand, one byte per call at times.
struct Endless {
    record: Vec<u8>,
    at: usize,
    served: u64,
}
impl Read for Endless {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.served += 1;
        if self.served.is_multiple_of(7) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let rest = &self.record[self.at..];
        let n = rest.len().min(out.len()).min(1 + usize::try_from(self.served % 50).unwrap());
        out[..n].copy_from_slice(&rest[..n]);
        self.at += n;
        if self.at == self.record.len() {
            // Loops over the record, skipping the 24-byte file header.
            self.at = 24;
        }
        Ok(n)
    }
}

#[test]
fn streams_from_an_endless_source_with_short_reads() {
    let record = Pcap::new(true, false, 96, 1).packet(1, 2, &[9; 40]).finish();
    let mut reader = PcapReader::new(Endless { record, at: 0, served: 0 }).unwrap();
    for number in 1..=20_000 {
        let packet = reader.next_packet().unwrap().unwrap();
        assert_eq!((packet.metadata.number, packet.data), (number, &[9; 40][..]));
    }
}

#[test]
fn io_errors_are_reported_with_their_offset() {
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    let file = Pcap::new(false, false, 96, 1).packet(0, 0, &[1]).finish();
    let mut reader = PcapReader::new(file.chain(Failing)).unwrap();
    assert!(reader.next_packet().unwrap().is_some());
    assert!(matches!(reader.next_packet().unwrap_err(), ReadError::Io { offset: 41, .. }));
    assert!(reader.next_packet().unwrap().is_none());
}

proptest! {
    #[test]
    fn arbitrary_input_never_panics_and_always_ends(
        valid_header in any::<bool>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..600),
    ) {
        let mut file = if valid_header { HEADER.to_vec() } else { Vec::new() };
        file.extend(&bytes);
        let options = ReaderOptions { max_packet_len: 128 };
        if let Ok(mut reader) = PcapReader::with_options(file.as_slice(), options) {
            // A record takes at least 16 bytes.
            let mut calls = 0;
            while let Ok(Some(packet)) = reader.next_packet() {
                prop_assert!(packet.data.len() <= 128);
                calls += 1;
                prop_assert!(calls <= file.len() / 16);
            }
            let position = usize::try_from(reader.position()).unwrap();
            prop_assert!(position <= file.len());
        }
    }

    #[test]
    fn round_trip(
        big in any::<bool>(),
        packets in proptest::collection::vec(
            (any::<u32>(), 0..1_000_000u32, proptest::collection::vec(any::<u8>(), 0..80)), 0..12),
    ) {
        let file = packets.iter()
            .fold(Pcap::new(big, false, 96, 1), |f, (s, us, data)| f.packet(*s, *us, data))
            .finish();
        let mut reader = open(&file).unwrap();
        for (secs, micros, data) in &packets {
            let packet = reader.next_packet().unwrap().unwrap();
            let time = Timestamp { secs: i64::from(*secs), nanos: micros * 1000 };
            prop_assert_eq!(packet.metadata.timestamp, time);
            prop_assert_eq!(packet.data, data.as_slice());
        }
        prop_assert!(reader.next_packet().unwrap().is_none());
    }
}
