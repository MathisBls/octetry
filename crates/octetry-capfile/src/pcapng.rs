use crate::{
    BlockProblem, ByteOrder, PacketLocation, ReadError, ReaderOptions, TimestampPrecision,
    common::{buffered, read_data, read_full, read_magic},
};
use octetry_core::{CapturedPacket, LinkType, PacketMetadata, Timestamp};
use std::io::{self, BufRead, BufReader, ErrorKind, Read};

/// Type of a section header block: the same in both byte orders.
pub(crate) const SECTION_HEADER: [u8; 4] = [0x0A, 0x0D, 0x0D, 0x0A];
const INTERFACE_DESCRIPTION: u32 = 1;
const OBSOLETE_PACKET: u32 = 2;
const SIMPLE_PACKET: u32 = 3;
const ENHANCED_PACKET: u32 = 6;
const BYTE_ORDER_MAGIC: u32 = 0x1A2B_3C4D;

const OPTION_END: u16 = 0;
const OPTION_TIMESTAMP_RESOLUTION: u16 = 9;
const OPTION_TIMESTAMP_OFFSET: u16 = 14;

/// Type and length, before the body.
const BLOCK_START_LEN: u32 = 8;
/// Type, length, and length again after the body.
const BLOCK_OVERHEAD: u32 = 12;
/// Fixed fields of enhanced and obsolete packet blocks.
const PACKET_FIELDS_LEN: u32 = 20;
/// Bounds the memory that interface descriptions can take.
const MAX_INTERFACES: usize = 65_536;

/// Duration of a timestamp unit.
#[derive(Debug, Clone, Copy)]
enum Resolution {
    /// 10^-n seconds, n being at most 19: this many units per second.
    Decimal(u64),
    /// 10^-n seconds, n being above 19: this many units per nanosecond. A 64-bit
    /// count of them is always less than one second.
    Finer(u128),
    /// 2^-n seconds.
    Binary(u32),
}

impl Resolution {
    /// Decodes `if_tsresol`.
    fn new(raw: u8) -> Self {
        let exponent = u32::from(raw & 0x7F);
        if raw & 0x80 != 0 {
            return Self::Binary(exponent);
        }
        match 10u64.checked_pow(exponent) {
            Some(per_second) => Self::Decimal(per_second),
            // Saturation is harmless: `split` divides a 64-bit count by it.
            None => Self::Finer(10u128.saturating_pow(exponent - 9)),
        }
    }
    fn precision(self) -> TimestampPrecision {
        match self {
            Self::Decimal(0..=1_000_000) | Self::Binary(0..=19) => TimestampPrecision::Micros,
            _ => TimestampPrecision::Nanos,
        }
    }
    /// Seconds and nanoseconds. Anything below a nanosecond is dropped.
    fn split(self, units: u64) -> (u64, u32) {
        const NANOS: u64 = 1_000_000_000;
        let (secs, nanos) = match self {
            Self::Decimal(per_second) => {
                let (secs, rest) = (units / per_second, units % per_second);
                // One of the two divides the other.
                let nanos = if per_second <= NANOS {
                    rest * (NANOS / per_second)
                } else {
                    rest / (per_second / NANOS)
                };
                (secs, nanos)
            }
            Self::Finer(per_nano) => (0, u64::try_from(u128::from(units) / per_nano).unwrap_or(0)),
            Self::Binary(exponent) => {
                let units = u128::from(units);
                let secs = units >> exponent;
                let nanos = ((units - (secs << exponent)) * u128::from(NANOS)) >> exponent;
                (u64::try_from(secs).unwrap_or(u64::MAX), u64::try_from(nanos).unwrap_or(0))
            }
        };
        (secs, u32::try_from(nanos).unwrap_or(0))
    }
}

/// What packets need from an interface description block.
#[derive(Debug, Clone, Copy)]
struct Interface {
    link_type: LinkType,
    snaplen: u32,
    resolution: Resolution,
    /// Seconds to add to timestamps.
    offset: i64,
}

impl Interface {
    fn timestamp(&self, units: u64) -> Timestamp {
        let (secs, nanos) = self.resolution.split(units);
        let secs = i64::try_from(secs).unwrap_or(i64::MAX).saturating_add(self.offset);
        Timestamp { secs, nanos }
    }
}

/// Block whose fixed fields were read, and whose data comes next in the source.
struct PacketBlock {
    start: u64,
    total: u32,
    /// The packet number is not known yet.
    metadata: PacketMetadata,
    captured_len: u32,
    data_offset: u64,
    /// Last fixed fields, for [`PacketLocation`].
    fields: [[u8; 4]; 3],
    /// Padding and options after the data.
    tail: u32,
}

/// Streaming pcapng reader. Memory use is bounded by one packet, a fixed buffer and
/// the interface descriptions of one section.
///
/// Reading is buffered internally; pass the raw source.
pub struct PcapngReader<R> {
    source: BufReader<R>,
    options: ReaderOptions,
    byte_order: ByteOrder,
    /// Interfaces of the current section.
    interfaces: Vec<Interface>,
    precision: TimestampPrecision,
    /// Grows to the largest packet seen and is never shrunk.
    buffer: Vec<u8>,
    offset: u64,
    packets: u64,
    location: Option<PacketLocation>,
    /// First packet block, read ahead by the constructor.
    ahead: Option<Result<Option<PacketBlock>, ReadError>>,
    pending: Option<ReadError>,
    finished: bool,
}

impl<R: Read> PcapngReader<R> {
    /// Opens a file with default options.
    pub fn new(source: R) -> Result<Self, ReadError> {
        Self::with_options(source, ReaderOptions::default())
    }

    /// Reads the first section header and the blocks before the first packet, so that
    /// [`precision`](Self::precision) is known. A problem met after the section header
    /// is reported by [`next_packet`](Self::next_packet).
    pub fn with_options(source: R, options: ReaderOptions) -> Result<Self, ReadError> {
        let mut source = buffered(source);
        let (magic, found) = read_magic(&mut source)?;
        Self::open(source, magic, found, options)
    }

    /// Continues after the magic number, of which `found` bytes were present.
    pub(crate) fn open(
        source: BufReader<R>,
        magic: [u8; 4],
        found: usize,
        options: ReaderOptions,
    ) -> Result<Self, ReadError> {
        if found < magic.len() {
            return Err(ReadError::TruncatedBlock { offset: 0 });
        }
        if magic != SECTION_HEADER {
            return Err(ReadError::UnknownMagic(u32::from_be_bytes(magic)));
        }
        let mut reader = Self {
            source,
            options,
            byte_order: ByteOrder::Little,
            interfaces: Vec::new(),
            precision: TimestampPrecision::Micros,
            buffer: Vec::new(),
            offset: 0,
            packets: 0,
            location: None,
            ahead: None,
            pending: None,
            finished: false,
        };
        let [len] = reader.fields(0)?;
        reader.read_section_header(0, len)?;
        reader.ahead = Some(reader.next_packet_block());
        Ok(reader)
    }

    /// Offset of the next block.
    pub fn position(&self) -> u64 {
        self.offset
    }

    /// Finest precision among the interfaces described so far, at least microseconds.
    pub fn precision(&self) -> TimestampPrecision {
        self.precision
    }

    /// Where the data of the last packet returned is, or `None` before the first one.
    pub fn location(&self) -> Option<PacketLocation> {
        self.location
    }

    /// Reads the next packet, or `None` at a clean end of file.
    ///
    /// Every error is fatal: after one, this method returns `Ok(None)`. If the file
    /// ends inside packet data or after it, the bytes present are delivered as a
    /// packet and the error comes with the next call.
    ///
    /// Packets of simple packet blocks have no timestamp: it is reported as zero.
    pub fn next_packet(&mut self) -> Result<Option<CapturedPacket<'_>>, ReadError> {
        if let Some(error) = self.pending.take() {
            return Err(error);
        }
        if self.finished {
            return Ok(None);
        }
        // Cleared again only when a whole block was read.
        self.finished = true;
        let block = match self.ahead.take() {
            Some(block) => block?,
            None => self.next_packet_block()?,
        };
        let Some(block) = block else { return Ok(None) };
        let PacketBlock { start, total, mut metadata, captured_len, data_offset, .. } = block;

        let limit = self.options.max_packet_len;
        let Some(len) = usize::try_from(captured_len).ok().filter(|_| captured_len <= limit) else {
            return Err(ReadError::RecordTooLarge { offset: start, len: captured_len, limit });
        };
        let found = read_data(&mut self.source, &mut self.buffer, len)
            .map_err(|source| ReadError::Io { offset: start, source })?;
        let location = PacketLocation::new(data_offset, found, block.fields);
        self.offset = location.end();
        if found < len {
            let error = ReadError::TruncatedRecord { offset: start, expected: captured_len, found };
            if found == 0 {
                return Err(error);
            }
            self.pending = Some(error);
        } else {
            match self.finish_block(start, total, block.tail) {
                Ok(()) => self.finished = false,
                Err(error @ ReadError::TruncatedBlock { .. }) => self.pending = Some(error),
                Err(error) => return Err(error),
            }
        }

        self.location = Some(location);
        self.packets += 1;
        metadata.number = self.packets;
        Ok(Some(CapturedPacket { metadata, data: self.buffer.get(..found).unwrap_or_default() }))
    }

    /// Reads blocks up to the data of the next packet, or the end of the file.
    fn next_packet_block(&mut self) -> Result<Option<PacketBlock>, ReadError> {
        loop {
            let start = self.offset;
            let mut raw = [[0; 4]; 2];
            let found = read_full(&mut self.source, raw.as_flattened_mut())
                .map_err(|source| ReadError::Io { offset: start, source })?;
            if found == 0 {
                return Ok(None);
            }
            if found < raw.as_flattened().len() {
                return Err(ReadError::TruncatedBlock { offset: start });
            }
            let [kind, len] = raw;
            if kind == SECTION_HEADER {
                self.read_section_header(start, len)?;
                continue;
            }
            let total = self.byte_order.u32(len);
            let kind = self.byte_order.u32(kind);
            let min = match kind {
                INTERFACE_DESCRIPTION => 20,
                SIMPLE_PACKET => 16,
                ENHANCED_PACKET | OBSOLETE_PACKET => BLOCK_OVERHEAD + PACKET_FIELDS_LEN,
                _ => BLOCK_OVERHEAD,
            };
            let body = body_len(start, total, min)?;
            let rest = match kind {
                INTERFACE_DESCRIPTION => self.read_interface(start, body)?,
                SIMPLE_PACKET => return self.read_simple_packet(start, total).map(Some),
                ENHANCED_PACKET | OBSOLETE_PACKET => {
                    return self.read_packet_fields(start, total, kind).map(Some);
                }
                _ => body,
            };
            self.finish_block(start, total, rest)?;
        }
    }

    /// Starts a section. The type was read, and `len` is not decoded because the byte
    /// order comes after it.
    fn read_section_header(&mut self, start: u64, len: [u8; 4]) -> Result<(), ReadError> {
        let [magic] = self.fields(start)?;
        self.byte_order = match (u32::from_le_bytes(magic), u32::from_be_bytes(magic)) {
            (BYTE_ORDER_MAGIC, _) => ByteOrder::Little,
            (_, BYTE_ORDER_MAGIC) => ByteOrder::Big,
            (_, other) => return Err(invalid(start, BlockProblem::ByteOrderMagic(other))),
        };
        let total = self.byte_order.u32(len);
        let body = body_len(start, total, 28)?;
        let [[a, b, c, d]] = self.fields(start)?;
        let (major, minor) = (self.byte_order.u16([a, b]), self.byte_order.u16([c, d]));
        // Version 1.2 is written by some tools and means 1.0.
        if major != 1 || !matches!(minor, 0 | 2) {
            return Err(ReadError::UnsupportedVersion { major, minor });
        }
        self.interfaces.clear();
        // The section length is not used: sections are delimited by their headers.
        self.finish_block(start, total, body - 8)
    }

    /// Returns how many bytes of the body are left.
    fn read_interface(&mut self, start: u64, body: u32) -> Result<u32, ReadError> {
        let order = self.byte_order;
        let [[l0, l1, _, _], snaplen] = self.fields(start)?;
        let mut interface = Interface {
            link_type: LinkType(order.u16([l0, l1])),
            snaplen: order.u32(snaplen),
            resolution: Resolution::Decimal(1_000_000),
            offset: 0,
        };
        let mut rest = body - 8;
        // The body length is a multiple of 4, and so is `rest`.
        while rest >= 4 {
            let [[c0, c1, l0, l1]] = self.fields(start)?;
            rest -= 4;
            let (code, len) = (order.u16([c0, c1]), order.u16([l0, l1]));
            if code == OPTION_END {
                break;
            }
            let wrong_length = invalid(start, BlockProblem::OptionLength { code, len });
            let padded = u32::from(len).next_multiple_of(4);
            let Some(after) = rest.checked_sub(padded) else { return Err(wrong_length) };
            match (code, len) {
                (OPTION_TIMESTAMP_RESOLUTION, 1) => {
                    let [[resolution, ..]] = self.fields(start)?;
                    interface.resolution = Resolution::new(resolution);
                }
                (OPTION_TIMESTAMP_OFFSET, 8) => {
                    let [a, b] = self.fields(start)?.map(|field| order.u32(field));
                    let (high, low) = if order == ByteOrder::Big { (a, b) } else { (b, a) };
                    interface.offset = join(high, low).cast_signed();
                }
                (OPTION_TIMESTAMP_RESOLUTION | OPTION_TIMESTAMP_OFFSET, _) => {
                    return Err(wrong_length);
                }
                _ => self.skip(start, padded)?,
            }
            rest = after;
        }
        if self.interfaces.len() >= MAX_INTERFACES {
            return Err(invalid(start, BlockProblem::TooManyInterfaces(MAX_INTERFACES)));
        }
        if interface.resolution.precision() == TimestampPrecision::Nanos {
            self.precision = TimestampPrecision::Nanos;
        }
        self.interfaces.push(interface);
        Ok(rest)
    }

    /// Fields of an enhanced packet block, or of the obsolete block it replaced.
    fn read_packet_fields(
        &mut self,
        start: u64,
        total: u32,
        kind: u32,
    ) -> Result<PacketBlock, ReadError> {
        let order = self.byte_order;
        let [id, high, fields @ ..] = self.fields::<5>(start)?;
        let id = if kind == OBSOLETE_PACKET {
            // The other half counts dropped packets.
            let [a, b, _, _] = id;
            u32::from(order.u16([a, b]))
        } else {
            order.u32(id)
        };
        let interface = self.interface(start, id)?;
        let [low, captured_len, original_len] = fields.map(|field| order.u32(field));
        let metadata = PacketMetadata {
            number: 0,
            timestamp: interface.timestamp(join(order.u32(high), low)),
            original_len,
            link_type: interface.link_type,
        };
        packet_block(start, total, metadata, captured_len, PACKET_FIELDS_LEN, fields)
    }

    fn read_simple_packet(&mut self, start: u64, total: u32) -> Result<PacketBlock, ReadError> {
        let order = self.byte_order;
        // These packets always belong to the first interface.
        let interface = self.interface(start, 0)?;
        let [raw] = self.fields(start)?;
        let original_len = order.u32(raw);
        // Not stored: it follows from the snapshot length, where 0 means unlimited.
        let captured_len = match interface.snaplen {
            0 => original_len,
            snaplen => original_len.min(snaplen),
        };
        let metadata = PacketMetadata {
            number: 0,
            timestamp: Timestamp { secs: 0, nanos: 0 },
            original_len,
            link_type: interface.link_type,
        };
        // The block starts with its type and length, as they are in the file.
        let [kind, len] = [SIMPLE_PACKET, total].map(|field| order.bytes(field));
        packet_block(start, total, metadata, captured_len, 4, [kind, len, raw])
    }

    fn interface(&self, start: u64, id: u32) -> Result<Interface, ReadError> {
        let interface = usize::try_from(id).ok().and_then(|id| self.interfaces.get(id));
        interface.copied().ok_or(invalid(start, BlockProblem::UnknownInterface(id)))
    }

    /// Skips the `rest` of the body, then checks the second copy of the length.
    fn finish_block(&mut self, start: u64, total: u32, rest: u32) -> Result<(), ReadError> {
        self.skip(start, rest)?;
        let [last] = self.fields(start)?;
        let last = self.byte_order.u32(last);
        if last != total {
            return Err(invalid(start, BlockProblem::LengthMismatch { first: total, last }));
        }
        self.offset = start + u64::from(total);
        Ok(())
    }

    /// Reads the next 32-bit fields of the block that begins at `start`.
    fn fields<const N: usize>(&mut self, start: u64) -> Result<[[u8; 4]; N], ReadError> {
        let mut raw = [[0; 4]; N];
        let found = read_full(&mut self.source, raw.as_flattened_mut())
            .map_err(|source| ReadError::Io { offset: start, source })?;
        if found < raw.as_flattened().len() {
            return Err(ReadError::TruncatedBlock { offset: start });
        }
        Ok(raw)
    }

    /// Skips bytes of the block that begins at `start`, without storing them.
    fn skip(&mut self, start: u64, len: u32) -> Result<(), ReadError> {
        match skip(&mut self.source, len) {
            Ok(true) => Ok(()),
            Ok(false) => Err(ReadError::TruncatedBlock { offset: start }),
            Err(source) => Err(ReadError::Io { offset: start, source }),
        }
    }
}

fn invalid(offset: u64, problem: BlockProblem) -> ReadError {
    ReadError::InvalidBlock { offset, problem }
}

fn join(high: u32, low: u32) -> u64 {
    u64::from(high) << 32 | u64::from(low)
}

/// Checks the length of a block and returns that of its body.
fn body_len(start: u64, total: u32, min: u32) -> Result<u32, ReadError> {
    if total < min || !total.is_multiple_of(4) {
        return Err(invalid(start, BlockProblem::Length(total)));
    }
    Ok(total - BLOCK_OVERHEAD)
}

/// Checks that the data fits after `fields_len` bytes of fixed fields.
fn packet_block(
    start: u64,
    total: u32,
    metadata: PacketMetadata,
    captured_len: u32,
    fields_len: u32,
    fields: [[u8; 4]; 3],
) -> Result<PacketBlock, ReadError> {
    let tail = (total - BLOCK_OVERHEAD - fields_len)
        .checked_sub(captured_len)
        .ok_or(invalid(start, BlockProblem::PacketLength(captured_len)))?;
    let data_offset = start + u64::from(BLOCK_START_LEN + fields_len);
    Ok(PacketBlock { start, total, metadata, captured_len, data_offset, fields, tail })
}

/// Returns false if the source ends first.
fn skip(source: &mut impl BufRead, len: u32) -> io::Result<bool> {
    let mut left = u64::from(len);
    while left > 0 {
        let available = match source.fill_buf() {
            Ok([]) => return Ok(false),
            Ok(bytes) => bytes.len(),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let step = usize::try_from(left).map_or(available, |left| left.min(available));
        source.consume(step);
        left -= step as u64;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolutions() {
        let split = |raw, units| Resolution::new(raw).split(units);
        assert_eq!(split(0, u64::MAX), (u64::MAX, 0));
        assert_eq!(split(3, 1_234), (1, 234_000_000));
        assert_eq!(split(6, 1_234_567), (1, 234_567_000));
        assert_eq!(split(9, 1_000_000_001), (1, 1));
        assert_eq!(split(12, 1_000_000_002_999), (1, 2));
        assert_eq!(split(19, u64::MAX), (1, 844_674_407));
        assert_eq!(split(20, u64::MAX), (0, 184_467_440));
        assert_eq!(split(28, u64::MAX), (0, 1));
        assert_eq!(split(29, u64::MAX), (0, 0));
        assert_eq!(split(127, 10), (0, 0));
        assert_eq!(split(0x80, 7), (7, 0));
        assert_eq!(split(0x81, 3), (1, 500_000_000));
        assert_eq!(split(0x80 | 32, 0x5_4000_0000), (5, 250_000_000));
        assert_eq!(split(0x80 | 64, u64::MAX), (0, 999_999_999));
        assert_eq!(split(0xFF, u64::MAX), (0, 0));
    }

    #[test]
    fn precision_is_the_closest_one_that_loses_nothing_above_a_nanosecond() {
        let precision = |raw| Resolution::new(raw).precision();
        for raw in [0, 6, 0x80, 0x80 | 19] {
            assert_eq!(precision(raw), TimestampPrecision::Micros, "{raw}");
        }
        for raw in [7, 9, 19, 127, 0x80 | 20, 0xFF] {
            assert_eq!(precision(raw), TimestampPrecision::Nanos, "{raw}");
        }
    }
}
