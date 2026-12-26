use std::io::{self, BufReader, ErrorKind, Read};
use thiserror::Error;

const BUFFER_LEN: usize = 64 * 1024;

/// Byte order of the file headers. Packet contents are unaffected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteOrder {
    /// Least significant byte first.
    Little,
    /// Most significant byte first.
    Big,
}

impl ByteOrder {
    pub(crate) fn u16(self, raw: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(raw),
            Self::Big => u16::from_be_bytes(raw),
        }
    }
    pub(crate) fn u32(self, raw: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(raw),
            Self::Big => u32::from_be_bytes(raw),
        }
    }
    pub(crate) fn bytes(self, value: u32) -> [u8; 4] {
        match self {
            Self::Little => value.to_le_bytes(),
            Self::Big => value.to_be_bytes(),
        }
    }
}

/// Unit of the fractional part of timestamps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimestampPrecision {
    /// Microseconds.
    Micros,
    /// Nanoseconds.
    Nanos,
}

/// Reader settings.
#[derive(Debug, Clone, Copy)]
pub struct ReaderOptions {
    /// Largest record accepted. It bounds the memory used by the reader: a
    /// corrupted length above it is an error, not an allocation.
    pub max_packet_len: u32,
}

impl Default for ReaderOptions {
    fn default() -> Self {
        Self { max_packet_len: 256 * 1024 }
    }
}

/// Fatal file error. Offsets are relative to the start of the file.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ReadError {
    /// The underlying source failed.
    #[error("read error at offset {offset}: {source}")]
    Io {
        /// Position of the failure.
        offset: u64,
        /// Cause.
        source: io::Error,
    },
    /// The file ends inside its header.
    #[error("file header is truncated: {found} of 24 bytes")]
    TruncatedFileHeader {
        /// Bytes present.
        found: usize,
    },
    /// Not a file of the expected format.
    #[error("not a supported capture file (magic number 0x{0:08x})")]
    UnknownMagic(u32),
    /// Version other than 2.4 for pcap, 1.0 and 1.2 for pcapng.
    #[error("unsupported file format version {major}.{minor}")]
    UnsupportedVersion {
        /// Major version.
        major: u16,
        /// Minor version.
        minor: u16,
    },
    /// Reserved bits are set next to the link type.
    #[error("reserved bits are set in the link type field (0x{0:08x})")]
    ReservedBits(u32),
    /// The file ends inside a record header.
    #[error("record header at offset {offset} is truncated: {found} of 16 bytes")]
    TruncatedRecordHeader {
        /// Position of the record.
        offset: u64,
        /// Bytes present.
        found: usize,
    },
    /// The file ends inside packet data. The bytes present were delivered first.
    #[error("record at offset {offset} is truncated: {found} of {expected} data bytes")]
    TruncatedRecord {
        /// Position of the record.
        offset: u64,
        /// Bytes announced.
        expected: u32,
        /// Bytes present.
        found: usize,
    },
    /// Record larger than the configured limit, most likely corruption.
    #[error("record at offset {offset} announces {len} bytes, above the limit of {limit}")]
    RecordTooLarge {
        /// Position of the record.
        offset: u64,
        /// Length announced.
        len: u32,
        /// Configured limit.
        limit: u32,
    },
    /// The file ends inside a pcapng block, outside packet data.
    #[error("block at offset {offset} is truncated")]
    TruncatedBlock {
        /// Position of the block.
        offset: u64,
    },
    /// A pcapng block contradicts itself or the blocks before it.
    #[error("block at offset {offset} is invalid: {problem}")]
    InvalidBlock {
        /// Position of the block.
        offset: u64,
        /// What is wrong.
        problem: BlockProblem,
    },
    /// The file no longer holds the packet that was indexed.
    #[error("the file changed: the packet at offset {offset} is no longer there")]
    FileChanged {
        /// Position of the packet data.
        offset: u64,
    },
}

/// What makes a pcapng block invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum BlockProblem {
    /// The length is not a multiple of 4, or too small for the type of the block.
    #[error("impossible length {0}")]
    Length(u32),
    /// The two copies of the length differ.
    #[error("length is {first} at the start and {last} at the end")]
    LengthMismatch {
        /// Length at the start.
        first: u32,
        /// Length at the end.
        last: u32,
    },
    /// The byte order of the section cannot be determined.
    #[error("unknown byte-order magic 0x{0:08x}")]
    ByteOrderMagic(u32),
    /// An option overruns the block or has the wrong length for its code.
    #[error("option {code} has an impossible length {len}")]
    OptionLength {
        /// Option code.
        code: u16,
        /// Length announced.
        len: u16,
    },
    /// Packet data overruns the block.
    #[error("{0} bytes of packet data do not fit in the block")]
    PacketLength(u32),
    /// The packet refers to an interface that was not described.
    #[error("interface {0} is not described")]
    UnknownInterface(u32),
    /// The section describes too many interfaces.
    #[error("more than {0} interfaces in a section")]
    TooManyInterfaces(usize),
}

pub(crate) fn buffered<R: Read>(source: R) -> BufReader<R> {
    BufReader::with_capacity(BUFFER_LEN, source)
}

/// Reads the first bytes of a file, which tell its format, and their count.
pub(crate) fn read_magic(source: &mut impl Read) -> Result<([u8; 4], usize), ReadError> {
    let mut magic = [0; 4];
    let found =
        read_full(source, &mut magic).map_err(|source| ReadError::Io { offset: 0, source })?;
    Ok((magic, found))
}

/// Reads packet data at the start of `buffer`, which grows if needed and is never
/// shrunk. Returns the byte count. The caller bounds `len`.
pub(crate) fn read_data(
    source: &mut impl Read,
    buffer: &mut Vec<u8>,
    len: usize,
) -> io::Result<usize> {
    if buffer.len() < len {
        buffer.resize(len, 0);
    }
    read_full(source, buffer.get_mut(..len).unwrap_or_default())
}

/// Fills `target` as far as the source allows and returns the byte count.
pub(crate) fn read_full(source: &mut impl Read, target: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while let Some(rest) = target.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match source.read(rest) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}
