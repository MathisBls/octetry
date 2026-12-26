use crate::{
    PacketLocation, PcapReader, PcapngReader, ReadError, ReaderOptions, TimestampPrecision,
    common::{buffered, read_magic},
    pcapng::SECTION_HEADER,
};
use octetry_core::CapturedPacket;
use std::io::Read;

/// Streaming reader for pcap and pcapng files: the first bytes tell which.
///
/// Reading is buffered internally; pass the raw source.
pub struct CaptureReader<R>(Format<R>);

enum Format<R> {
    Pcap(PcapReader<R>),
    Pcapng(PcapngReader<R>),
}

impl<R: Read> CaptureReader<R> {
    /// Detects the format with default options.
    pub fn new(source: R) -> Result<Self, ReadError> {
        Self::with_options(source, ReaderOptions::default())
    }

    /// Detects the format and reads the file header.
    pub fn with_options(source: R, options: ReaderOptions) -> Result<Self, ReadError> {
        let mut source = buffered(source);
        let (magic, found) = read_magic(&mut source)?;
        Ok(Self(if magic == SECTION_HEADER {
            Format::Pcapng(PcapngReader::open(source, magic, found, options)?)
        } else {
            Format::Pcap(PcapReader::open(source, magic, found, options)?)
        }))
    }

    /// Reads the next packet, or `None` at a clean end of file. See
    /// [`PcapReader::next_packet`] and [`PcapngReader::next_packet`].
    pub fn next_packet(&mut self) -> Result<Option<CapturedPacket<'_>>, ReadError> {
        match &mut self.0 {
            Format::Pcap(reader) => reader.next_packet(),
            Format::Pcapng(reader) => reader.next_packet(),
        }
    }

    /// Offset of the next record or block, to report progress.
    pub fn position(&self) -> u64 {
        match &self.0 {
            Format::Pcap(reader) => reader.position(),
            Format::Pcapng(reader) => reader.position(),
        }
    }

    /// Precision at which timestamps are best displayed. In a pcapng file, it can
    /// become finer when an interface is described after the first packet.
    pub fn precision(&self) -> TimestampPrecision {
        match &self.0 {
            Format::Pcap(reader) => reader.header().precision,
            Format::Pcapng(reader) => reader.precision(),
        }
    }

    /// Where the data of the last packet returned is, or `None` before the first one.
    pub fn location(&self) -> Option<PacketLocation> {
        match &self.0 {
            Format::Pcap(reader) => reader.location(),
            Format::Pcapng(reader) => reader.location(),
        }
    }
}
