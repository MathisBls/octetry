use crate::conversation::Traffic;
use crate::pieces::{Content, Origin, Overlap, OverlapContent, Pieces, piece_cost};
use octetry_core::{Address, Timestamp};
use std::{
    collections::{BTreeMap, HashMap},
    time::Duration,
};

/// Largest payload that IPv4 and IPv6 fragments can describe.
const MAX_PAYLOAD: u64 = 65_535;

/// One IP fragment.
#[derive(Debug, Clone, Copy)]
pub struct IpFragment<'a> {
    /// Position in the capture.
    pub number: u64,
    /// Capture time.
    pub timestamp: Timestamp,
    /// Source address, IPv4 or IPv6.
    pub source: Address,
    /// Destination address, of the same family.
    pub destination: Address,
    /// Identification: 16 bits in IPv4, 32 in IPv6.
    pub id: u32,
    /// Protocol (IPv4), or next header of the fragment header (IPv6).
    pub protocol: u8,
    /// Position of this payload in the original one, in bytes.
    pub offset: u32,
    /// "More fragments" flag.
    pub more: bool,
    /// Captured payload of the fragment, without link padding.
    pub payload: &'a [u8],
    /// Payload length on the wire; may exceed what was captured.
    pub wire_len: u32,
    /// Length of the whole packet on the wire, only added up in [`Datagram::traffic`].
    pub packet_len: u32,
}

/// Bounds of a [`Defragmenter`].
#[derive(Debug, Clone, Copy)]
pub struct FragmentLimits {
    /// Incomplete datagrams kept. Beyond it, the oldest one is evicted.
    pub max_datagrams: usize,
    /// Fragments per datagram, duplicates included. Beyond it, the datagram is discarded.
    pub max_fragments: usize,
    /// Bytes held for incomplete datagrams. Beyond it, the oldest ones are evicted.
    pub max_memory: usize,
    /// Capture time allowed between the first fragment received and the last one.
    pub timeout: Duration,
}

impl Default for FragmentLimits {
    fn default() -> Self {
        Self {
            max_datagrams: 4096,
            max_fragments: 2048,
            max_memory: 16 << 20,
            // RFC 8200, section 4.5; within the range of RFC 1122, section 3.3.2.
            timeout: Duration::from_secs(60),
        }
    }
}

/// Why a fragment was ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FragmentError {
    /// Addresses are not two IPv4 or two IPv6 addresses.
    Addresses,
    /// The capture lacks a part of the payload, so the datagram cannot be rebuilt.
    NotCaptured,
    /// It has no payload although more fragments follow.
    Empty,
    /// Its length is not a multiple of 8 although more fragments follow.
    Unaligned,
    /// It ends beyond the largest possible payload.
    TooLong,
    /// It contradicts the end of the datagram given by another fragment.
    InconsistentEnd,
    /// It is larger than the whole memory budget.
    MemoryLimit,
    /// Its datagram was already discarded.
    Discarded,
}

/// Why an incomplete datagram was dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    /// Some fragments did not come in time.
    Timeout,
    /// The oldest datagram made room for others.
    Evicted,
    /// IPv6 fragments overlap, which RFC 8200 forbids.
    Overlap,
    /// Too many fragments.
    TooManyFragments,
    /// The capture ended.
    Finished,
}

/// Incomplete datagram that was given up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DroppedDatagram {
    /// Source address.
    pub source: Address,
    /// Destination address.
    pub destination: Address,
    /// Identification.
    pub id: u32,
    /// Reason.
    pub reason: DropReason,
    /// Fragments received, in order of arrival.
    pub packets: Vec<u64>,
}

/// Part of a datagram brought by one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FragmentSource {
    /// Packet number.
    pub packet: u64,
    /// First byte in the reassembled payload.
    pub offset: u32,
    /// Length.
    pub len: u32,
}

/// Reassembled datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram {
    /// Source address.
    pub source: Address,
    /// Destination address.
    pub destination: Address,
    /// Identification.
    pub id: u32,
    /// Protocol of the payload, from the fragment at offset 0.
    pub protocol: u8,
    /// Whole payload.
    pub payload: Vec<u8>,
    /// Origin of each part of the payload, in order. They cover it exactly.
    pub sources: Vec<FragmentSource>,
    /// Worst overlap met; `None` if no byte came twice.
    pub overlap: Option<OverlapContent>,
    /// Packets it took, duplicates included.
    pub traffic: Traffic,
}

/// What became of a fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FragmentStatus {
    /// Kept until the others come.
    Pending,
    /// It completed its datagram.
    Complete(Datagram),
    /// Its whole datagram was dropped, as [`FragmentResult::dropped`] tells.
    Dropped,
    /// It was ignored. Its datagram, if any, is unchanged.
    Rejected(FragmentError),
}

/// Result of [`Defragmenter::push`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct FragmentResult {
    /// What became of the fragment.
    pub status: FragmentStatus,
    /// Bytes of this fragment that had already been received.
    pub overlap: Option<Overlap>,
    /// Datagrams given up meanwhile.
    pub dropped: Vec<DroppedDatagram>,
}

/// RFC 791 identifies a datagram by addresses, protocol and identification; RFC 8200 leaves
/// the protocol out.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key {
    source: Address,
    destination: Address,
    id: u32,
    protocol: Option<u8>,
}

struct Partial {
    serial: u64,
    started: Timestamp,
    protocol: u8,
    pieces: Pieces,
    /// Payload length, known from the last fragment.
    total: Option<u64>,
    packets: Vec<u64>,
    bytes: u64,
    overlap: Option<OverlapContent>,
    /// Already reported as dropped: only remembered to ignore what is left of it.
    discarded: bool,
}

impl Partial {
    fn cost(&self) -> usize {
        self.pieces.cost().saturating_add(self.packets.capacity() * size_of::<u64>())
    }
    fn contradicts(&self, end: u64, more: bool) -> bool {
        match self.total {
            Some(total) => end > total || (!more && end != total),
            None => !more && self.pieces.end() > end,
        }
    }
    fn discard(&mut self, key: Key, reason: DropReason) -> DroppedDatagram {
        self.discarded = true;
        self.pieces = Pieces::default();
        dropped(key, reason, std::mem::take(&mut self.packets))
    }
    fn assemble(mut self, key: Key) -> Datagram {
        let mut payload = Vec::with_capacity(usize::try_from(self.pieces.covered()).unwrap_or(0));
        let mut sources = Vec::new();
        while let Some((offset, piece)) = self.pieces.pop_first() {
            if let Content::Bytes(bytes) = piece.content() {
                payload.extend_from_slice(bytes);
                sources.push(FragmentSource {
                    packet: piece.origin.packet,
                    offset: u32::try_from(offset).unwrap_or(u32::MAX),
                    len: u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                });
            }
        }
        Datagram {
            source: key.source,
            destination: key.destination,
            id: key.id,
            protocol: self.protocol,
            payload,
            sources,
            overlap: self.overlap,
            traffic: Traffic { packets: self.packets.len() as u64, bytes: self.bytes },
        }
    }
}

fn dropped(key: Key, reason: DropReason, packets: Vec<u64>) -> DroppedDatagram {
    let Key { source, destination, id, .. } = key;
    DroppedDatagram { source, destination, id, reason, packets }
}

/// Rebuilds the payload of fragmented IPv4 and IPv6 packets.
///
/// Overlapping IPv4 fragments: the first data received wins. Overlapping IPv6 fragments: the
/// datagram is discarded, except for exact duplicates (RFC 8200, section 4.5).
#[derive(Default)]
pub struct Defragmenter {
    limits: FragmentLimits,
    partials: HashMap<Key, Partial>,
    /// Same entries, oldest first.
    order: BTreeMap<u64, Key>,
    next_serial: u64,
    memory: usize,
}

impl Defragmenter {
    /// Creates an empty defragmenter.
    pub fn new(limits: FragmentLimits) -> Self {
        Self { limits, ..Self::default() }
    }
    /// Bytes held for incomplete datagrams; at most `max_memory` between two calls.
    pub fn memory(&self) -> usize {
        self.memory
    }
    /// Incomplete datagrams, those discarded but still remembered included.
    pub fn pending(&self) -> usize {
        self.partials.len()
    }
    /// Adds one fragment. A packet that is not fragmented comes back as it is.
    pub fn push(&mut self, fragment: &IpFragment<'_>) -> FragmentResult {
        let mut dropped = self.expire(fragment.timestamp);
        let mut overlap = None;
        let status = match self.check(fragment) {
            Err(error) => FragmentStatus::Rejected(error),
            // RFC 6946: an IPv6 "atomic" fragment ignores the others.
            Ok(key) if fragment.offset == 0 && !fragment.more => {
                FragmentStatus::Complete(whole(key, fragment))
            }
            Ok(key) => self.store(key, fragment, &mut overlap, &mut dropped),
        };
        FragmentResult { status, overlap, dropped }
    }
    /// Drops the datagrams that timed out at `now`. `push` does it too.
    pub fn expire(&mut self, now: Timestamp) -> Vec<DroppedDatagram> {
        let mut dropped = Vec::new();
        while let Some(key) = self.order.first_entry().map(|entry| *entry.get()) {
            if !self.is_expired(key, now) {
                break;
            }
            dropped.extend(self.drop_datagram(key, DropReason::Timeout));
        }
        dropped
    }
    /// Drops everything at the end of the capture.
    pub fn finish(&mut self) -> Vec<DroppedDatagram> {
        let mut dropped = Vec::new();
        while let Some((_, key)) = self.order.pop_first() {
            dropped.extend(self.drop_datagram(key, DropReason::Finished));
        }
        dropped
    }

    fn check(&self, fragment: &IpFragment<'_>) -> Result<Key, FragmentError> {
        let &IpFragment { source, destination, id, more, wire_len, .. } = fragment;
        let protocol = match (source, destination) {
            (Address::Ipv4(_), Address::Ipv4(_)) => Some(fragment.protocol),
            (Address::Ipv6(_), Address::Ipv6(_)) => None,
            _ => return Err(FragmentError::Addresses),
        };
        if u32::try_from(fragment.payload.len()).ok() != Some(wire_len) {
            return Err(FragmentError::NotCaptured);
        }
        if u64::from(fragment.offset) + u64::from(wire_len) > MAX_PAYLOAD {
            return Err(FragmentError::TooLong);
        }
        if more && wire_len == 0 {
            return Err(FragmentError::Empty);
        }
        if more && wire_len % 8 != 0 {
            return Err(FragmentError::Unaligned);
        }
        Ok(Key { source, destination, id, protocol })
    }

    fn store(
        &mut self,
        key: Key,
        fragment: &IpFragment<'_>,
        overlap: &mut Option<Overlap>,
        dropped: &mut Vec<DroppedDatagram>,
    ) -> FragmentStatus {
        // Timestamps may go backwards, so expiry in order of arrival can miss this one.
        if self.is_expired(key, fragment.timestamp) {
            dropped.extend(self.drop_datagram(key, DropReason::Timeout));
        }
        let end = u64::from(fragment.offset) + u64::from(fragment.wire_len);
        if let Some(partial) = self.partials.get(&key) {
            if partial.discarded {
                return FragmentStatus::Rejected(FragmentError::Discarded);
            }
            if partial.contradicts(end, fragment.more) {
                return FragmentStatus::Rejected(FragmentError::InconsistentEnd);
            }
        }
        // Such a fragment would evict all the others, then itself.
        if piece_cost(fragment.payload.len()) > self.limits.max_memory {
            return FragmentStatus::Rejected(FragmentError::MemoryLimit);
        }

        let mut partial = self.partials.remove(&key).unwrap_or_else(|| self.start(fragment));
        self.memory = self.memory.saturating_sub(partial.cost());
        partial.packets.push(fragment.number);
        partial.bytes = partial.bytes.saturating_add(fragment.packet_len.into());
        if fragment.offset == 0 && partial.pieces.first_offset() != Some(0) {
            partial.protocol = fragment.protocol;
        }
        if !fragment.more {
            partial.total = Some(end);
        }
        let offset = u64::from(fragment.offset);
        let origin = Origin { packet: fragment.number, timestamp: fragment.timestamp };
        let duplicate = partial.pieces.holds(offset, fragment.payload);
        *overlap = partial.pieces.insert(offset, Content::Bytes(fragment.payload), origin);
        partial.overlap = partial.overlap.max(overlap.map(|overlap| overlap.content));

        let forbidden = key.protocol.is_none() && overlap.is_some() && !duplicate;
        let mut status = FragmentStatus::Pending;
        if forbidden {
            dropped.push(partial.discard(key, DropReason::Overlap));
            status = FragmentStatus::Dropped;
        } else if partial.total == Some(partial.pieces.covered()) {
            self.order.remove(&partial.serial);
            return FragmentStatus::Complete(partial.assemble(key));
        } else if partial.packets.len() >= self.limits.max_fragments {
            dropped.push(partial.discard(key, DropReason::TooManyFragments));
            status = FragmentStatus::Dropped;
        }
        self.memory = self.memory.saturating_add(partial.cost());
        self.order.insert(partial.serial, key);
        self.partials.insert(key, partial);
        while self.memory > self.limits.max_memory
            || self.partials.len() > self.limits.max_datagrams
        {
            let Some((_, oldest)) = self.order.pop_first() else { break };
            dropped.extend(self.drop_datagram(oldest, DropReason::Evicted));
            if oldest == key {
                status = FragmentStatus::Dropped;
            }
        }
        status
    }

    fn start(&mut self, fragment: &IpFragment<'_>) -> Partial {
        let serial = self.next_serial;
        self.next_serial = serial.wrapping_add(1);
        Partial {
            serial,
            started: fragment.timestamp,
            protocol: fragment.protocol,
            pieces: Pieces::default(),
            total: None,
            packets: Vec::new(),
            bytes: 0,
            overlap: None,
            discarded: false,
        }
    }

    fn is_expired(&self, key: Key, now: Timestamp) -> bool {
        self.partials
            .get(&key)
            .is_some_and(|partial| elapsed(partial.started, now) > self.limits.timeout)
    }

    /// Returns nothing for a datagram that was already reported.
    fn drop_datagram(&mut self, key: Key, reason: DropReason) -> Option<DroppedDatagram> {
        let partial = self.partials.remove(&key)?;
        self.order.remove(&partial.serial);
        self.memory = self.memory.saturating_sub(partial.cost());
        (!partial.discarded).then(|| dropped(key, reason, partial.packets))
    }
}

fn whole(key: Key, fragment: &IpFragment<'_>) -> Datagram {
    let source = FragmentSource { packet: fragment.number, offset: 0, len: fragment.wire_len };
    Datagram {
        source: key.source,
        destination: key.destination,
        id: key.id,
        protocol: fragment.protocol,
        payload: fragment.payload.to_vec(),
        sources: if fragment.payload.is_empty() { Vec::new() } else { vec![source] },
        overlap: None,
        traffic: Traffic { packets: 1, bytes: fragment.packet_len.into() },
    }
}

/// Zero if time went backwards.
fn elapsed(from: Timestamp, to: Timestamp) -> Duration {
    let nanos = |t: Timestamp| i128::from(t.secs) * 1_000_000_000 + i128::from(t.nanos);
    let nanos = u128::try_from(nanos(to) - nanos(from)).unwrap_or(0);
    let secs = u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX);
    Duration::new(secs, u32::try_from(nanos % 1_000_000_000).unwrap_or(0))
}
