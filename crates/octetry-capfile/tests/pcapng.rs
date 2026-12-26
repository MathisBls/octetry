//! Behavior of the pcapng reader on valid, damaged and hostile files.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_capfile::{
    BlockProblem, CaptureReader, PcapngReader, ReadError, ReaderOptions, TimestampPrecision,
};
use octetry_core::{LinkType, Timestamp};
use octetry_testkit::{Pcap, Pcapng, fixtures};
use std::io::{self, Read};

/// Written by hand from the specification, not by the test kit.
#[rustfmt::skip]
const SECTION: [u8; 28] = [
    0x0A, 0x0D, 0x0D, 0x0A, 28, 0, 0, 0, 0x4D, 0x3C, 0x2B, 0x1A, 1, 0, 0, 0,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 28, 0, 0, 0,
];
#[rustfmt::skip]
const INTERFACE: [u8; 20] = [1, 0, 0, 0, 20, 0, 0, 0, 1, 0, 0, 0, 0, 0, 4, 0, 20, 0, 0, 0];
#[rustfmt::skip]
const PACKET: [u8; 36] = [
    6, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 7, 0, 0, 0,
    3, 0, 0, 0, 9, 0, 0, 0, b'a', b'b', b'c', 0, 36, 0, 0, 0,
];

fn open(bytes: &[u8]) -> PcapngReader<&[u8]> {
    PcapngReader::new(bytes).unwrap()
}

/// Number, time, original length, link type and data of every packet, then the error.
type Summary = (Vec<(u64, Timestamp, u32, u16, Vec<u8>)>, Option<ReadError>);

fn read_all(bytes: &[u8]) -> Summary {
    let mut reader = open(bytes);
    let mut packets = Vec::new();
    let error = loop {
        match reader.next_packet() {
            Ok(Some(p)) => {
                let m = p.metadata;
                let link_type = m.link_type.0;
                packets.push((m.number, m.timestamp, m.original_len, link_type, p.data.to_vec()));
            }
            Ok(None) => break None,
            Err(error) => break Some(error),
        }
    };
    assert!(reader.next_packet().unwrap().is_none());
    assert!(reader.position() <= bytes.len() as u64);
    (packets, error)
}

fn problem(bytes: &[u8]) -> (u64, BlockProblem) {
    match read_all(bytes) {
        (packets, Some(ReadError::InvalidBlock { offset, problem })) if packets.is_empty() => {
            (offset, problem)
        }
        other => panic!("{other:?}"),
    }
}

fn at(secs: i64, nanos: u32) -> Timestamp {
    Timestamp { secs, nanos }
}

#[test]
fn reads_a_hand_written_file() {
    let file = [&SECTION[..], &INTERFACE, &PACKET].concat();
    let mut reader = open(&file);
    assert_eq!(reader.precision(), TimestampPrecision::Micros);
    // The first packet was looked up but not consumed.
    assert_eq!((reader.position(), reader.location()), (48, None));
    let packet = reader.next_packet().unwrap().unwrap();
    assert_eq!(packet.data, b"abc");
    assert_eq!((packet.metadata.number, packet.metadata.original_len), (1, 9));
    assert_eq!(packet.metadata.link_type, LinkType::ETHERNET);
    // 2^32 + 7 microseconds.
    assert_eq!(packet.metadata.timestamp, at(4294, 967_303_000));
    let location = reader.location().unwrap();
    assert_eq!((location.offset(), location.captured_len()), (76, 3));
    assert_eq!(reader.position(), 84);
    assert!(reader.next_packet().unwrap().is_none());
}

#[test]
fn sections_reset_interfaces_and_byte_order() {
    let file = Pcapng::new(false)
        .interface(1, 0, &[])
        .packet(0, 1_000_000, &[1])
        .section(true)
        .interface(101, 0, &[(9, &[0]), (14, &100i64.to_be_bytes())])
        .packet(0, 5, &[2, 2])
        .section(false)
        .interface(147, 0, &[(9, &[0]), (14, &(-100i64).to_le_bytes())])
        .packet(0, 5, &[])
        .packet(1, 5, &[])
        .finish();
    let (packets, error) = read_all(&file);
    let expected = [
        (1, at(1, 0), 1, 1, vec![1]),
        (2, at(105, 0), 2, 101, vec![2, 2]),
        (3, at(-95, 0), 0, 147, vec![]),
    ];
    assert_eq!(packets, expected);
    let expected = BlockProblem::UnknownInterface(1);
    assert!(matches!(error, Some(ReadError::InvalidBlock { problem, .. }) if problem == expected));
}

#[test]
fn all_packet_blocks_and_unknown_blocks() {
    for big in [false, true] {
        let word = |v: u32| if big { v.to_be_bytes() } else { v.to_le_bytes() };
        let half = |v: u16| if big { v.to_be_bytes() } else { v.to_le_bytes() };
        // Interface 1, 65535 dropped packets.
        let obsolete =
            [&half(1)[..], &half(0xFFFF), &word(0), &word(3), &word(2), &word(8), &[7, 7, 0, 0]];
        let enhanced = [word(0), word(0), word(4), word(1), word(1)];
        // Data, padding, then a comment, which is ignored.
        let comment = [&half(1)[..], &half(2), b"hi\0\0", &[0; 4]].concat();
        let enhanced = [enhanced.as_flattened(), &[9, 0, 0, 0], &comment].concat();
        let file = Pcapng::new(big)
            .block(0x0BAD, &vec![0xAA; 200_000])
            .interface(1, 5, &[])
            .interface(101, 0, &[])
            .block(2, &obsolete.concat())
            .block(5, &[1; 12])
            .simple_packet(3, &[1, 2, 3])
            .simple_packet(100, &[1, 2, 3, 4, 5])
            .block(6, &enhanced)
            .finish();
        let (packets, error) = read_all(&file);
        assert!(error.is_none(), "{error:?}");
        let expected = [
            (1, at(0, 3000), 8, 101, vec![7, 7]),
            (2, at(0, 0), 3, 1, vec![1, 2, 3]),
            (3, at(0, 0), 100, 1, vec![1, 2, 3, 4, 5]),
            (4, at(0, 4000), 1, 1, vec![9]),
        ];
        assert_eq!(packets, expected);
    }
}

#[test]
fn the_finest_interface_gives_the_precision() {
    let precision = |raw: u8| {
        let file = Pcapng::new(false).interface(1, 0, &[]).interface(1, 0, &[(9, &[raw])]);
        open(&file.finish()).precision()
    };
    assert_eq!(precision(3), TimestampPrecision::Micros);
    assert_eq!(precision(9), TimestampPrecision::Nanos);
    assert_eq!(precision(0x80 | 30), TimestampPrecision::Nanos);
}

#[test]
fn rejects_what_is_not_a_supported_file() {
    let error = |bytes: &[u8]| PcapngReader::new(bytes).err().unwrap();
    for cut in 0..SECTION.len() {
        assert!(matches!(error(&SECTION[..cut]), ReadError::TruncatedBlock { offset: 0 }));
    }
    let patched = |offset: usize, bytes: &[u8]| {
        let mut file = SECTION;
        file[offset..offset + bytes.len()].copy_from_slice(bytes);
        error(&file)
    };
    let invalid = |error: ReadError| match error {
        ReadError::InvalidBlock { offset: 0, problem } => problem,
        other => panic!("{other:?}"),
    };
    assert!(matches!(patched(0, b"GIF8"), ReadError::UnknownMagic(0x4749_4638)));
    assert_eq!(invalid(patched(8, &[0; 4])), BlockProblem::ByteOrderMagic(0));
    assert_eq!(invalid(patched(4, &[24])), BlockProblem::Length(24));
    assert_eq!(invalid(patched(4, &[30])), BlockProblem::Length(30));
    let mismatch = BlockProblem::LengthMismatch { first: 28, last: 32 };
    assert_eq!(invalid(patched(24, &[32])), mismatch);
    assert!(matches!(patched(12, &[2]), ReadError::UnsupportedVersion { major: 2, minor: 0 }));
    assert!(matches!(patched(14, &[1]), ReadError::UnsupportedVersion { major: 1, minor: 1 }));
    let mut minor_two = SECTION;
    minor_two[14] = 2;
    assert!(open(&minor_two).next_packet().unwrap().is_none());
}

#[test]
fn invalid_blocks_are_located() {
    let file = || Pcapng::new(false).interface(1, 0, &[]);
    let patched = |offset: usize, value: u8| {
        let mut file = [&SECTION[..], &INTERFACE, &PACKET].concat();
        file[offset] = value;
        problem(&file)
    };
    assert_eq!(patched(52, 33), (48, BlockProblem::Length(33)));
    assert_eq!(patched(52, 28), (48, BlockProblem::Length(28)));
    assert_eq!(patched(68, 5), (48, BlockProblem::PacketLength(5)));
    assert_eq!(patched(56, 1), (48, BlockProblem::UnknownInterface(1)));
    assert_eq!(patched(80, 40), (48, BlockProblem::LengthMismatch { first: 36, last: 40 }));
    assert_eq!(patched(32, 16), (28, BlockProblem::Length(16)));
    // The snapshot length allows more data than the block has.
    assert_eq!(
        problem(&file().simple_packet(9, &[0; 8]).finish()),
        (48, BlockProblem::PacketLength(9))
    );
    let orphan = Pcapng::new(false).simple_packet(0, &[]).finish();
    assert_eq!(problem(&orphan), (28, BlockProblem::UnknownInterface(0)));

    let option = |code, value: &[u8]| {
        problem(&Pcapng::new(false).interface(1, 0, &[(code, value)]).finish())
    };
    assert_eq!(option(9, &[6, 6]), (28, BlockProblem::OptionLength { code: 9, len: 2 }));
    assert_eq!(option(14, &[0; 4]), (28, BlockProblem::OptionLength { code: 14, len: 4 }));
    // An option longer than its block.
    let overrun = Pcapng::new(false).block(1, &[1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0xFF, 0xFF]);
    let expected = BlockProblem::OptionLength { code: 2, len: 0xFFFF };
    assert_eq!(problem(&overrun.finish()), (28, expected));
}

#[test]
fn the_end_of_options_is_optional_and_final() {
    // Resolution without an end marker, then one hidden after the marker.
    let bare = [1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 0, 0, 0, 0];
    let hidden = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 0, 0, 0, 0];
    let time = |body: &[u8]| {
        let file = Pcapng::new(false).block(1, body).packet(0, 2, &[]).finish();
        read_all(&file).0[0].1
    };
    assert_eq!(time(&bare), at(2, 0));
    assert_eq!(time(&hidden), at(0, 2000));
}

#[test]
fn every_cut_yields_what_precedes_it_then_one_error() {
    let file = [&SECTION[..], &INTERFACE, &PACKET, &PACKET].concat();
    let second = 48 + 36;
    for cut in second..=file.len() {
        let (packets, error) = read_all(&file[..cut]);
        assert_eq!(packets[0].4, b"abc");
        let present = (cut - second).saturating_sub(28).min(3);
        if present > 0 {
            assert_eq!((&packets[1].4[..], packets[1].2), (&b"abc"[..present], 9));
        }
        assert_eq!(packets.len(), if present > 0 { 2 } else { 1 }, "cut {cut}");
        match (cut - second, error) {
            (0 | 36, None) => {}
            (1..28 | 31..36, Some(ReadError::TruncatedBlock { offset: 84 })) => {}
            (28..31, Some(ReadError::TruncatedRecord { offset: 84, expected: 3, found })) => {
                assert_eq!(found, present);
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn the_packet_limit_is_inclusive() {
    let file = Pcapng::new(false)
        .interface(1, 0, &[])
        .packet(0, 0, &[1; 8])
        .packet(0, 0, &[1; 9])
        .finish();
    let options = ReaderOptions { max_packet_len: 8 };
    let mut reader = PcapngReader::with_options(&file[..], options).unwrap();
    assert_eq!(reader.next_packet().unwrap().unwrap().data.len(), 8);
    let error = reader.next_packet().unwrap_err();
    assert!(matches!(error, ReadError::RecordTooLarge { offset: 88, len: 9, limit: 8 }));
    assert!(reader.next_packet().unwrap().is_none());
}

#[test]
fn a_large_unknown_block_is_skipped_as_a_stream() {
    // 64 MiB of zeros, which end with a wrong length.
    let start = [&SECTION[..], &[0xAD, 0x0B, 0, 0, 0, 0, 0, 4]].concat();
    let mut reader = PcapngReader::new(start.chain(io::repeat(0))).unwrap();
    let error = reader.next_packet().unwrap_err();
    let expected = BlockProblem::LengthMismatch { first: 0x0400_0000, last: 0 };
    assert!(
        matches!(error, ReadError::InvalidBlock { offset: 28, problem } if problem == expected)
    );
}

#[test]
fn interfaces_are_limited() {
    let interface = INTERFACE.repeat(65_536);
    let mut file = [&SECTION[..], &interface].concat();
    assert!(open(&file).next_packet().unwrap().is_none());
    file.extend(INTERFACE);
    assert_eq!(problem(&file).1, BlockProblem::TooManyInterfaces(65_536));
}

/// Serves one byte per call, with interruptions.
struct Slow<'a>(&'a [u8], bool);
impl Read for Slow<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.1 = !self.1;
        if self.1 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let n = out.len().min(1);
        self.0.read(&mut out[..n])
    }
}

#[test]
fn the_format_is_detected_with_short_reads() {
    for (name, file) in fixtures() {
        let mut whole = CaptureReader::new(&file[..]).unwrap();
        let mut slow = CaptureReader::new(Slow(&file, false)).unwrap();
        assert_eq!(whole.precision(), slow.precision());
        while let Ok(Some(expected)) = whole.next_packet() {
            let packet = slow.next_packet().unwrap().unwrap();
            assert_eq!((packet.metadata, packet.data), (expected.metadata, expected.data));
        }
        assert_eq!((whole.position(), whole.location()), (slow.position(), slow.location()));
        assert_eq!(slow.next_packet().is_err(), name == "cut_file.pcap");
    }
    let error = CaptureReader::new(&b"GIF89a"[..]).err().unwrap();
    assert!(matches!(error, ReadError::UnknownMagic(0x4749_4638)));
    let error = CaptureReader::new(&[0x0A, 0x0D][..]).err().unwrap();
    assert!(matches!(error, ReadError::TruncatedFileHeader { found: 2 }));
}

#[test]
fn io_errors_are_reported_with_their_offset() {
    struct Failing;
    impl Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }
    let file = [&SECTION[..], &INTERFACE, &PACKET].concat();
    let mut reader = PcapngReader::new(file.chain(Failing)).unwrap();
    assert!(reader.next_packet().unwrap().is_some());
    assert!(matches!(reader.next_packet().unwrap_err(), ReadError::Io { offset: 84, .. }));
    assert!(reader.next_packet().unwrap().is_none());
    let empty = Pcap::new(false, false, 96, 1).finish();
    let mut reader = CaptureReader::new(empty.chain(Failing)).unwrap();
    assert!(matches!(reader.next_packet().unwrap_err(), ReadError::Io { offset: 24, .. }));
}
