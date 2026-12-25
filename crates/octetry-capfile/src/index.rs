use crate::{ReadError, common::read_data};
use octetry_core::{CapturedPacket, LinkType, PacketMetadata, Timestamp};
use std::io::{Read, Seek, SeekFrom};

/// Header bytes that precede packet data in every supported record or block, and
/// that [`PacketLocation`] remembers a digest of. They include the lengths and,
/// except in simple packet blocks, part of the timestamp.
const CHECKED_LEN: usize = 12;

/// Where the data of a packet is in its file. Only readers create it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketLocation {
    offset: u64,
    captured_len: u32,
    check: u16,
}

impl PacketLocation {
    /// `fields` are the `CHECKED_LEN` bytes before the data.
    pub(crate) fn new(offset: u64, captured_len: usize, fields: [[u8; 4]; 3]) -> Self {
        // Readers refuse lengths above a 32-bit limit: this never saturates.
        let captured_len = u32::try_from(captured_len).unwrap_or(u32::MAX);
        Self { offset, captured_len, check: digest(fields) }
    }
    /// Offset of the first data byte from the start of the file.
    pub fn offset(self) -> u64 {
        self.offset
    }
    /// Data bytes present in the file.
    pub fn captured_len(self) -> u32 {
        self.captured_len
    }
    /// Offset after the last data byte.
    pub(crate) fn end(self) -> u64 {
        self.offset + u64::from(self.captured_len)
    }
}

/// Not cryptographic: it detects a file that was replaced, not a forgery.
fn digest([a, b, c]: [[u8; 4]; 3]) -> u16 {
    let [a, b, c] = [a, b, c].map(u32::from_le_bytes);
    let mixed = (a ^ b.rotate_left(11) ^ c.rotate_left(21)).wrapping_mul(0x9E37_79B1);
    let [high, low, _, _] = mixed.to_be_bytes();
    u16::from_be_bytes([high, low])
}

/// Fields ordered to leave little padding.
#[derive(Debug, Clone, Copy)]
struct Entry {
    offset: u64,
    secs: i64,
    nanos: u32,
    captured_len: u32,
    original_len: u32,
    link_type: LinkType,
    check: u16,
}

const _: () = assert!(size_of::<Entry>() == 32);

/// Metadata and location of packets, in 32 bytes each.
///
/// It can be used while the file is still being read: packets already pushed do not
/// change.
#[derive(Debug, Clone, Default)]
pub struct CaptureIndex {
    entries: Vec<Entry>,
}

impl CaptureIndex {
    /// Appends a packet. Packets must be pushed in file order, without gaps: the
    /// packet number is not stored but deduced from the position.
    pub fn push(&mut self, metadata: PacketMetadata, location: PacketLocation) {
        let PacketMetadata { number: _, timestamp, original_len, link_type } = metadata;
        let PacketLocation { offset, captured_len, check } = location;
        let Timestamp { secs, nanos } = timestamp;
        self.entries.push(Entry {
            offset,
            secs,
            nanos,
            captured_len,
            original_len,
            link_type,
            check,
        });
    }

    /// Packets indexed so far.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True before the first packet.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Packet at `position`, counted from 0: packet number 1 is at position 0.
    pub fn get(&self, position: usize) -> Option<(PacketMetadata, PacketLocation)> {
        let entry = self.entries.get(position)?;
        let metadata = PacketMetadata {
            number: position as u64 + 1,
            timestamp: Timestamp { secs: entry.secs, nanos: entry.nanos },
            original_len: entry.original_len,
            link_type: entry.link_type,
        };
        let Entry { offset, captured_len, check, .. } = *entry;
        Some((metadata, PacketLocation { offset, captured_len, check }))
    }
}

/// Reads indexed packets again, in any order.
///
/// Each packet takes one seek and one read, so the source needs no buffering.
pub struct PacketSource<R> {
    source: R,
}

impl<R: Read + Seek> PacketSource<R> {
    /// `source` must be the file that was indexed, from its start.
    pub fn new(source: R) -> Self {
        Self { source }
    }

    /// Reads the packet at `position`, counted from 0, or returns `None` if it is not
    /// in the index.
    pub fn read<'b>(
        &mut self,
        index: &CaptureIndex,
        position: usize,
        buffer: &'b mut Vec<u8>,
    ) -> Result<Option<CapturedPacket<'b>>, ReadError> {
        let Some((metadata, location)) = index.get(position) else { return Ok(None) };
        self.read_at(metadata, location, buffer).map(Some)
    }

    /// Reads one packet into `buffer`, whose previous contents are lost and whose
    /// allocation is reused.
    ///
    /// If the file was cut or the header of the packet changed, the result is
    /// [`ReadError::FileChanged`]. A change limited to packet data is not detected.
    pub fn read_at<'b>(
        &mut self,
        metadata: PacketMetadata,
        location: PacketLocation,
        buffer: &'b mut Vec<u8>,
    ) -> Result<CapturedPacket<'b>, ReadError> {
        let PacketLocation { offset, captured_len, check } = location;
        let changed = ReadError::FileChanged { offset };
        let io_error = |source| ReadError::Io { offset, source };
        // Fails only where memory cannot hold the packet either.
        let len = usize::try_from(captured_len).ok().and_then(|len| len.checked_add(CHECKED_LEN));
        let (Some(len), Some(start)) = (len, offset.checked_sub(CHECKED_LEN as u64)) else {
            return Err(changed);
        };
        self.source.seek(SeekFrom::Start(start)).map_err(io_error)?;
        let found = read_data(&mut self.source, buffer, len).map_err(io_error)?;
        let record = buffer.get(..len).filter(|_| found == len);
        match record.and_then(|record| record.split_first_chunk::<CHECKED_LEN>()) {
            Some((&[a, b, c, d, e, f, g, h, i, j, k, l], data))
                if digest([[a, b, c, d], [e, f, g, h], [i, j, k, l]]) == check =>
            {
                Ok(CapturedPacket { metadata, data })
            }
            _ => Err(changed),
        }
    }
}
