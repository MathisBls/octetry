use crate::pcapng::SECTION_HEADER;
use octetry_core::{CapturedPacket, LinkType, Timestamp};
use std::{
    collections::HashMap,
    io::{self, BufWriter, Write},
};
use thiserror::Error;

const NANOS_PER_SEC: u32 = 1_000_000_000;
/// Snapshot length written in pcap headers unless the caller chooses another one.
const DEFAULT_SNAPLEN: u32 = 256 * 1024;

/// Reason why a packet was not written.
///
/// Except after [`WriteError::Io`], nothing was written and the writer is still usable.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WriteError {
    /// The underlying sink failed. The file may end with a partial packet.
    #[error("write error: {0}")]
    Io(#[from] io::Error),
    /// The data does not fit in the file format, or exceeds the snapshot length.
    #[error("packet of {len} bytes is above the limit of {limit}")]
    PacketTooLarge {
        /// Captured length.
        len: usize,
        /// Largest length accepted.
        limit: u32,
    },
    /// The file format cannot represent the time.
    #[error("timestamp {}.{:09} cannot be represented", .0.secs, .0.nanos)]
    Timestamp(Timestamp),
    /// A pcap file has a single link type.
    #[error("link type {} differs from that of the file, {}", .found.0, .expected.0)]
    LinkType {
        /// Link type of the file.
        expected: LinkType,
        /// Link type of the packet.
        found: LinkType,
    },
}

fn checked_len(data: &[u8], limit: u32) -> Result<u32, WriteError> {
    let len = data.len();
    let fits = u32::try_from(len).ok().filter(|len| *len <= limit);
    fits.ok_or(WriteError::PacketTooLarge { len, limit })
}

fn into_inner<W: Write>(sink: BufWriter<W>) -> Result<W, WriteError> {
    sink.into_inner().map_err(|error| WriteError::Io(error.into_error()))
}

/// Writes little-endian pcap files with nanosecond timestamps.
///
/// Writing is buffered internally; pass the raw sink. End with
/// [`flush`](Self::flush) or [`into_inner`](Self::into_inner): dropping the writer
/// hides the errors of the last write.
pub struct PcapWriter<W: Write> {
    sink: BufWriter<W>,
    link_type: LinkType,
    snaplen: u32,
}

impl<W: Write> PcapWriter<W> {
    /// Writes the file header, with a snapshot length of 256 KiB.
    pub fn new(sink: W, link_type: LinkType) -> Result<Self, WriteError> {
        Self::with_snaplen(sink, link_type, DEFAULT_SNAPLEN)
    }

    /// Writes the file header. Packets with more captured bytes than `snaplen` will be
    /// refused.
    pub fn with_snaplen(sink: W, link_type: LinkType, snaplen: u32) -> Result<Self, WriteError> {
        let mut sink = BufWriter::new(sink);
        sink.write_all(&0xA1B2_3C4D_u32.to_le_bytes())?;
        sink.write_all(&2u16.to_le_bytes())?;
        sink.write_all(&4u16.to_le_bytes())?;
        for word in [0, 0, snaplen, u32::from(link_type.0)] {
            sink.write_all(&word.to_le_bytes())?;
        }
        Ok(Self { sink, link_type, snaplen })
    }

    /// Appends a packet. Its number is not stored.
    pub fn write_packet(&mut self, packet: CapturedPacket<'_>) -> Result<(), WriteError> {
        let CapturedPacket { metadata, data } = packet;
        if metadata.link_type != self.link_type {
            let (expected, found) = (self.link_type, metadata.link_type);
            return Err(WriteError::LinkType { expected, found });
        }
        let captured_len = checked_len(data, self.snaplen)?;
        let Timestamp { secs, nanos } = metadata.timestamp;
        let secs = u32::try_from(secs).ok().filter(|_| nanos < NANOS_PER_SEC);
        let secs = secs.ok_or(WriteError::Timestamp(metadata.timestamp))?;
        for word in [secs, nanos, captured_len, metadata.original_len] {
            self.sink.write_all(&word.to_le_bytes())?;
        }
        Ok(self.sink.write_all(data)?)
    }

    /// Sends buffered data to the sink.
    pub fn flush(&mut self) -> Result<(), WriteError> {
        Ok(self.sink.flush()?)
    }

    /// Sends buffered data to the sink and returns it.
    pub fn into_inner(self) -> Result<W, WriteError> {
        into_inner(self.sink)
    }
}

/// Fields and overhead of an enhanced packet block.
const PACKET_OVERHEAD: u32 = 32;

/// Writes little-endian pcapng files with nanosecond timestamps, in one section.
///
/// [`PacketMetadata`](octetry_core::PacketMetadata) does not name an interface, so one
/// is described per link type, when the first packet that needs it is written.
///
/// Writing is buffered internally; pass the raw sink. End with
/// [`flush`](Self::flush) or [`into_inner`](Self::into_inner): dropping the writer
/// hides the errors of the last write.
pub struct PcapngWriter<W: Write> {
    sink: BufWriter<W>,
    interfaces: HashMap<LinkType, u32>,
    clamped: u64,
}

impl<W: Write> PcapngWriter<W> {
    /// Writes the section header.
    pub fn new(sink: W) -> Result<Self, WriteError> {
        let mut sink = BufWriter::new(sink);
        sink.write_all(&SECTION_HEADER)?;
        sink.write_all(&28u32.to_le_bytes())?;
        sink.write_all(&0x1A2B_3C4D_u32.to_le_bytes())?;
        sink.write_all(&1u16.to_le_bytes())?;
        sink.write_all(&0u16.to_le_bytes())?;
        // The length of the section is not known in advance.
        sink.write_all(&(-1i64).to_le_bytes())?;
        sink.write_all(&28u32.to_le_bytes())?;
        Ok(Self { sink, interfaces: HashMap::new(), clamped: 0 })
    }

    /// Appends a packet. Its number is not stored.
    ///
    /// The format holds times from 1970 to July 2554. The time of a packet outside this
    /// range is replaced by the nearest bound and counted in [`clamped`](Self::clamped).
    pub fn write_packet(&mut self, packet: CapturedPacket<'_>) -> Result<(), WriteError> {
        let CapturedPacket { metadata, data } = packet;
        // Leaves room for the overhead and 3 bytes of padding.
        let captured_len = checked_len(data, u32::MAX - PACKET_OVERHEAD - 3)?;
        let padded_len = captured_len.next_multiple_of(4);
        let Timestamp { secs, nanos } = metadata.timestamp;
        if nanos >= NANOS_PER_SEC {
            return Err(WriteError::Timestamp(metadata.timestamp));
        }
        let exact = i128::from(secs) * i128::from(NANOS_PER_SEC) + i128::from(nanos);
        let units = u64::try_from(exact).unwrap_or(if exact < 0 { 0 } else { u64::MAX });
        self.clamped += u64::from(i128::from(units) != exact);
        let [h0, h1, h2, h3, l0, l1, l2, l3] = units.to_be_bytes();
        let high = u32::from_be_bytes([h0, h1, h2, h3]);
        let low = u32::from_be_bytes([l0, l1, l2, l3]);

        let interface = self.interface(metadata.link_type)?;
        let total = PACKET_OVERHEAD + padded_len;
        for word in [6, total, interface, high, low, captured_len, metadata.original_len] {
            self.sink.write_all(&word.to_le_bytes())?;
        }
        self.sink.write_all(data)?;
        for _ in captured_len..padded_len {
            self.sink.write_all(&[0])?;
        }
        Ok(self.sink.write_all(&total.to_le_bytes())?)
    }

    /// Number of packets whose time the format cannot hold.
    pub fn clamped(&self) -> u64 {
        self.clamped
    }

    /// Returns the interface of a link type, after describing it if it is new.
    fn interface(&mut self, link_type: LinkType) -> Result<u32, WriteError> {
        if let Some(id) = self.interfaces.get(&link_type) {
            return Ok(*id);
        }
        // There are at most 65536 link types: this never saturates.
        let id = u32::try_from(self.interfaces.len()).unwrap_or(u32::MAX);
        // Unlimited snapshot length, nanosecond resolution, end of options.
        let options = u32::from_le_bytes([9, 0, 1, 0]);
        for word in [1, 32, u32::from(link_type.0), 0, options, 9, 0, 32] {
            self.sink.write_all(&word.to_le_bytes())?;
        }
        self.interfaces.insert(link_type, id);
        Ok(id)
    }

    /// Sends buffered data to the sink.
    pub fn flush(&mut self) -> Result<(), WriteError> {
        Ok(self.sink.flush()?)
    }

    /// Sends buffered data to the sink and returns it.
    pub fn into_inner(self) -> Result<W, WriteError> {
        into_inner(self.sink)
    }
}
