use crate::{
    ByteOrder, PacketLocation, ReadError, ReaderOptions, TimestampPrecision,
    common::{buffered, read_data, read_full, read_magic},
};
use octetry_core::{CapturedPacket, LinkType, PacketMetadata, Timestamp};
use std::io::{BufReader, Read};

const FILE_HEADER_LEN: usize = 24;
const RECORD_HEADER_LEN: usize = 16;
const MAGIC_MICROS: u32 = 0xA1B2_C3D4;
const MAGIC_NANOS: u32 = 0xA1B2_3C4D;

/// Decoded file header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcapHeader {
    /// Byte order of the headers.
    pub byte_order: ByteOrder,
    /// Timestamp unit.
    pub precision: TimestampPrecision,
    /// Announced snapshot length. Informational: see [`ReaderOptions::max_packet_len`].
    pub snaplen: u32,
    /// Link type of every packet in the file.
    pub link_type: LinkType,
    /// Length in bytes of the frame check sequence, when the file states it.
    pub fcs_len: Option<u8>,
}

/// Streaming reader. Memory use is bounded by one packet plus a fixed buffer.
///
/// Reading is buffered internally; pass the raw source.
pub struct PcapReader<R> {
    source: BufReader<R>,
    header: PcapHeader,
    options: ReaderOptions,
    /// Grows to the largest packet seen and is never shrunk.
    buffer: Vec<u8>,
    offset: u64,
    packets: u64,
    location: Option<PacketLocation>,
    pending: Option<ReadError>,
    finished: bool,
}

impl<R: Read> PcapReader<R> {
    /// Reads the file header with default options.
    pub fn new(source: R) -> Result<Self, ReadError> {
        Self::with_options(source, ReaderOptions::default())
    }

    /// Reads the file header.
    pub fn with_options(source: R, options: ReaderOptions) -> Result<Self, ReadError> {
        let mut source = buffered(source);
        let (magic, found) = read_magic(&mut source)?;
        Self::open(source, magic, found, options)
    }

    /// Continues after the magic number, of which `found` bytes were present.
    pub(crate) fn open(
        mut source: BufReader<R>,
        magic: [u8; 4],
        found: usize,
        options: ReaderOptions,
    ) -> Result<Self, ReadError> {
        let mut rest = [0; FILE_HEADER_LEN - 4];
        let found = found
            + read_full(&mut source, &mut rest)
                .map_err(|source| ReadError::Io { offset: 0, source })?;
        let header = parse_file_header(magic, &rest, found)?;
        Ok(Self {
            source,
            header,
            options,
            buffer: Vec::new(),
            offset: FILE_HEADER_LEN as u64,
            packets: 0,
            location: None,
            pending: None,
            finished: false,
        })
    }

    /// File header.
    pub fn header(&self) -> &PcapHeader {
        &self.header
    }

    /// Offset of the next record.
    pub fn position(&self) -> u64 {
        self.offset
    }

    /// Where the data of the last packet returned is, or `None` before the first one.
    pub fn location(&self) -> Option<PacketLocation> {
        self.location
    }

    /// Reads the next packet, or `None` at a clean end of file.
    ///
    /// Every error is fatal, because the format has no marker to resynchronize
    /// on: after one, this method returns `Ok(None)`. If the file ends inside
    /// packet data, the bytes present are delivered as a packet and the error
    /// comes with the next call.
    ///
    /// This is not an `Iterator`: the packet borrows a buffer that the next call
    /// overwrites.
    pub fn next_packet(&mut self) -> Result<Option<CapturedPacket<'_>>, ReadError> {
        if let Some(error) = self.pending.take() {
            return Err(error);
        }
        if self.finished {
            return Ok(None);
        }
        // Cleared again only when a whole record was read.
        self.finished = true;
        let start = self.offset;
        let io_error = |source| ReadError::Io { offset: start, source };

        let mut raw = [0; RECORD_HEADER_LEN];
        let found = read_full(&mut self.source, &mut raw).map_err(io_error)?;
        if found == 0 {
            return Ok(None);
        }
        if found < RECORD_HEADER_LEN {
            return Err(ReadError::TruncatedRecordHeader { offset: start, found });
        }
        let [secs, fraction, captured_len, original_len] =
            words(&raw).map(|word| self.header.byte_order.u32(word));

        let limit = self.options.max_packet_len;
        let too_large = ReadError::RecordTooLarge { offset: start, len: captured_len, limit };
        let Some(len) = usize::try_from(captured_len).ok().filter(|_| captured_len <= limit) else {
            return Err(too_large);
        };
        let found = read_data(&mut self.source, &mut self.buffer, len).map_err(io_error)?;
        if found < len {
            let error = ReadError::TruncatedRecord { offset: start, expected: captured_len, found };
            if found == 0 {
                return Err(error);
            }
            self.pending = Some(error);
        } else {
            self.finished = false;
        }

        let data_offset = start + RECORD_HEADER_LEN as u64;
        let [_, fields @ ..] = words(&raw);
        let location = PacketLocation::new(data_offset, found, fields);
        self.offset = location.end();
        self.location = Some(location);
        self.packets += 1;
        let metadata = PacketMetadata {
            number: self.packets,
            timestamp: timestamp(secs, fraction, self.header.precision),
            original_len,
            link_type: self.header.link_type,
        };
        Ok(Some(CapturedPacket { metadata, data: self.buffer.get(..found).unwrap_or_default() }))
    }
}

/// Splits a record header into its four fields.
fn words(raw: &[u8; RECORD_HEADER_LEN]) -> [[u8; 4]; 4] {
    let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o, p] = *raw;
    [[a, b, c, d], [e, f, g, h], [i, j, k, l], [m, n, o, p]]
}

/// An out-of-range fraction is carried over to the seconds.
fn timestamp(secs: u32, fraction: u32, precision: TimestampPrecision) -> Timestamp {
    let (per_second, nanos_per_unit) = match precision {
        TimestampPrecision::Micros => (1_000_000, 1_000),
        TimestampPrecision::Nanos => (1_000_000_000, 1),
    };
    Timestamp {
        secs: i64::from(secs) + i64::from(fraction / per_second),
        nanos: (fraction % per_second) * nanos_per_unit,
    }
}

fn parse_file_header(
    magic: [u8; 4],
    rest: &[u8; FILE_HEADER_LEN - 4],
    found: usize,
) -> Result<PcapHeader, ReadError> {
    let [a0, a1, b0, b1, _, _, _, _, _, _, _, _, s0, s1, s2, s3, l0, l1, l2, l3] = *rest;
    // Identify the format first: a short foreign file is better reported as such.
    let (byte_order, precision) = match (u32::from_be_bytes(magic), u32::from_le_bytes(magic)) {
        _ if found < magic.len() => return Err(ReadError::TruncatedFileHeader { found }),
        (MAGIC_MICROS, _) => (ByteOrder::Big, TimestampPrecision::Micros),
        (MAGIC_NANOS, _) => (ByteOrder::Big, TimestampPrecision::Nanos),
        (_, MAGIC_MICROS) => (ByteOrder::Little, TimestampPrecision::Micros),
        (_, MAGIC_NANOS) => (ByteOrder::Little, TimestampPrecision::Nanos),
        (other, _) => return Err(ReadError::UnknownMagic(other)),
    };
    if found < FILE_HEADER_LEN {
        return Err(ReadError::TruncatedFileHeader { found });
    }
    let (major, minor) = (byte_order.u16([a0, a1]), byte_order.u16([b0, b1]));
    if (major, minor) != (2, 4) {
        return Err(ReadError::UnsupportedVersion { major, minor });
    }
    // | FCS len (4) | R (1) | P (1) | Reserved3 (10) | LinkType (16) |
    let link = byte_order.u32([l0, l1, l2, l3]);
    if link & 0x0BFF_0000 != 0 {
        return Err(ReadError::ReservedBits(link));
    }
    let [fcs, _, t0, t1] = link.to_be_bytes();
    Ok(PcapHeader {
        byte_order,
        precision,
        snaplen: byte_order.u32([s0, s1, s2, s3]),
        link_type: LinkType(u16::from_be_bytes([t0, t1])),
        // The field counts 16-bit words.
        fcs_len: (fcs & 0x04 != 0).then_some((fcs >> 4) * 2),
    })
}
