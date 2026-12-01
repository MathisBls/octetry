use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

/// Half-open range `[start, end)`, relative to the start of the captured packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ByteRange {
    start: u32,
    end: u32,
}

impl ByteRange {
    /// Returns `None` if `start > end`.
    pub const fn new(start: u32, end: u32) -> Option<Self> {
        if start <= end { Some(Self { start, end }) } else { None }
    }
    /// Range of `len` bytes; the end saturates at `u32::MAX`.
    pub const fn at(start: u32, len: u32) -> Self {
        Self { start, end: start.saturating_add(len) }
    }
    /// First byte included.
    pub const fn start(self) -> u32 {
        self.start
    }
    /// First byte excluded.
    pub const fn end(self) -> u32 {
        self.end
    }
    /// Length in bytes.
    pub const fn len(self) -> u32 {
        self.end - self.start
    }
    /// True for a computed field that maps to no bytes.
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }
    /// Resolves the range; `None` if it falls outside `bytes`.
    pub fn slice(self, bytes: &[u8]) -> Option<&[u8]> {
        bytes.get(usize::try_from(self.start).ok()?..usize::try_from(self.end).ok()?)
    }
}

/// Instant since the Unix epoch, with nanosecond resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp {
    /// Seconds since the epoch.
    pub secs: i64,
    /// Fraction, in nanoseconds.
    pub nanos: u32,
}

/// Link type, using LINKTYPE registry values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LinkType(pub u16);

impl LinkType {
    /// IEEE 802.3 Ethernet.
    pub const ETHERNET: Self = Self(1);
}

/// Record metadata: `Copy` and borrow-free, so it can be kept around.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketMetadata {
    /// Position in the capture, starting at 1.
    pub number: u64,
    /// Capture time.
    pub timestamp: Timestamp,
    /// Length on the wire; may exceed the captured length.
    pub original_len: u32,
    /// Link type of the capturing interface.
    pub link_type: LinkType,
}

/// Borrowed view of a packet. The reader owns the buffer.
/// The captured length is `data.len()`: a single source of truth.
#[derive(Debug, Clone, Copy)]
pub struct CapturedPacket<'a> {
    /// Record metadata.
    pub metadata: PacketMetadata,
    /// Captured bytes.
    pub data: &'a [u8],
}

/// Address suitable for the packet list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Address {
    /// Link-layer address.
    Mac([u8; 6]),
    /// IPv4.
    Ipv4(Ipv4Addr),
    /// IPv6.
    Ipv6(Ipv6Addr),
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mac([a, b, c, d, e, g]) => {
                write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
            }
            Self::Ipv4(v) => v.fmt(f),
            Self::Ipv6(v) => v.fmt(f),
        }
    }
}

/// Endpoints: the innermost layer overrides the outer ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Endpoints {
    /// Addresses (source, destination).
    pub addresses: Option<(Address, Address)>,
    /// Ports (source, destination).
    pub ports: Option<(u16, u16)>,
}
