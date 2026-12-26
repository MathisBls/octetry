//! Ordered, non-overlapping byte ranges where the first data received wins.

use octetry_core::Timestamp;
use std::collections::BTreeMap;

/// What is known about bytes received twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum OverlapContent {
    /// Same bytes: a plain retransmission.
    Identical,
    /// Some bytes could not be compared, and the others are the same.
    Unknown,
    /// At least one byte differs. The first one received was kept.
    Different,
}

/// Range received twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlap {
    /// First byte received twice.
    pub offset: u64,
    /// Distance from the first to the last byte received twice.
    pub len: u64,
    /// Result of the comparison.
    pub content: OverlapContent,
}

impl Overlap {
    /// Smallest overlap covering both.
    pub(crate) fn merge(self, other: Self) -> Self {
        let offset = self.offset.min(other.offset);
        let end = self.offset.saturating_add(self.len).max(other.offset.saturating_add(other.len));
        Self { offset, len: end - offset, content: self.content.max(other.content) }
    }
}

/// Packet that brought a piece.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Origin {
    pub packet: u64,
    pub timestamp: Timestamp,
}

/// Bytes, or the length of bytes that the capture is known to lack.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Content<'a> {
    Bytes(&'a [u8]),
    Missing(u64),
}

impl<'a> Content<'a> {
    pub fn len(self) -> u64 {
        match self {
            Self::Bytes(bytes) => len(bytes),
            Self::Missing(len) => len,
        }
    }
    /// Part between two positions, clamped to the content.
    pub fn part(self, from: u64, to: u64) -> Self {
        let (to, from) = (to.min(self.len()), from.min(self.len()));
        match self {
            Self::Bytes(bytes) => {
                let range = usize::try_from(from).ok().zip(usize::try_from(to).ok());
                Self::Bytes(range.and_then(|(from, to)| bytes.get(from..to)).unwrap_or_default())
            }
            Self::Missing(_) => Self::Missing(to.saturating_sub(from)),
        }
    }
    fn compare(self, other: Self) -> OverlapContent {
        match (self, other) {
            (Self::Bytes(x), Self::Bytes(y)) if x == y => OverlapContent::Identical,
            (Self::Bytes(_), Self::Bytes(_)) => OverlapContent::Different,
            _ => OverlapContent::Unknown,
        }
    }
}

pub(crate) fn len(bytes: &[u8]) -> u64 {
    u64::try_from(bytes.len()).unwrap_or(u64::MAX)
}

pub(crate) struct Piece {
    pub origin: Origin,
    /// `None` if the capture lacks these bytes.
    bytes: Option<Box<[u8]>>,
    len: u64,
}

impl Piece {
    pub fn content(&self) -> Content<'_> {
        self.bytes.as_deref().map_or(Content::Missing(self.len), Content::Bytes)
    }
    fn cost(&self) -> usize {
        piece_cost(self.bytes.as_ref().map_or(0, |bytes| bytes.len()))
    }
}

/// Estimated bookkeeping of one piece: map entry, node slack and allocator header.
const PIECE_COST: usize = 2 * (size_of::<Piece>() + size_of::<u64>());

/// Memory charged for a piece of `len` bytes.
pub(crate) fn piece_cost(len: usize) -> usize {
    len.saturating_add(PIECE_COST)
}

#[derive(Default)]
pub(crate) struct Pieces {
    map: BTreeMap<u64, Piece>,
    cost: usize,
    covered: u64,
}

impl Pieces {
    /// Memory held, bookkeeping included.
    pub fn cost(&self) -> usize {
        self.cost
    }
    /// Bytes covered by all pieces.
    pub fn covered(&self) -> u64 {
        self.covered
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    pub fn first_offset(&self) -> Option<u64> {
        self.map.first_key_value().map(|(offset, _)| *offset)
    }
    /// End of the last piece, 0 without any.
    pub fn end(&self) -> u64 {
        self.map.last_key_value().map_or(0, |(offset, piece)| offset.saturating_add(piece.len))
    }
    pub fn pop_first(&mut self) -> Option<(u64, Piece)> {
        let (offset, piece) = self.map.pop_first()?;
        self.cost = self.cost.saturating_sub(piece.cost());
        self.covered = self.covered.saturating_sub(piece.len);
        Some((offset, piece))
    }
    /// True if a piece holds exactly these bytes at this place.
    pub fn holds(&self, offset: u64, bytes: &[u8]) -> bool {
        self.map.get(&offset).is_some_and(|piece| piece.bytes.as_deref() == Some(bytes))
    }
    /// Adds the bytes that are not covered yet, and compares the others.
    pub fn insert(&mut self, offset: u64, content: Content<'_>, origin: Origin) -> Option<Overlap> {
        let end = offset.saturating_add(content.len());
        if end == offset {
            return None;
        }
        let before = self.map.range(..offset).next_back();
        let first = before
            .filter(|(start, piece)| start.saturating_add(piece.len) > offset)
            .map_or(offset, |(start, _)| *start);
        let mut overlap: Option<Overlap> = None;
        let mut free = Vec::new();
        let mut at = offset;
        for (&start, piece) in self.map.range(first..end) {
            if start > at {
                free.push((at, start));
            }
            let from = start.max(offset);
            let to = start.saturating_add(piece.len).min(end);
            let known = piece.content().part(from - start, to - start);
            let found = Overlap {
                offset: from,
                len: to - from,
                content: known.compare(content.part(from - offset, to - offset)),
            };
            overlap = Some(overlap.map_or(found, |overlap| overlap.merge(found)));
            at = to;
        }
        if at < end {
            free.push((at, end));
        }
        for (from, to) in free {
            let content = content.part(from - offset, to - offset);
            let bytes = match content {
                Content::Bytes(bytes) => Some(bytes.into()),
                Content::Missing(_) => None,
            };
            let piece = Piece { origin, bytes, len: content.len() };
            self.cost = self.cost.saturating_add(piece.cost());
            self.covered = self.covered.saturating_add(piece.len);
            self.map.insert(from, piece);
        }
        overlap
    }
}
