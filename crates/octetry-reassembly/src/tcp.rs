use crate::{
    ConversationId, Direction, Overlap, OverlapContent, TcpFlags, TcpHeader,
    pieces::{self, Content, Origin, Pieces},
};
use octetry_core::Timestamp;
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Largest window TCP can offer (RFC 7323, section 2.3). A segment further than this from the
/// expected sequence number is not a part of the stream.
const MAX_WINDOW: u64 = 1 << 30;

/// One TCP segment.
#[derive(Debug, Clone, Copy)]
pub struct TcpSegment<'a> {
    /// Position in the capture.
    pub number: u64,
    /// Capture time.
    pub timestamp: Timestamp,
    /// Header.
    pub header: TcpHeader,
    /// Captured payload, without link padding.
    pub payload: &'a [u8],
    /// Payload length on the wire; may exceed what was captured.
    pub wire_len: u32,
}

/// Bounds of a [`TcpReassembler`].
#[derive(Debug, Clone, Copy)]
pub struct TcpLimits {
    /// Directions followed. Beyond it, the least recently active one is given up.
    pub max_streams: usize,
    /// Bytes held per direction behind a hole. Beyond it, the hole is reported as a gap.
    pub max_pending: usize,
    /// Delivered bytes remembered per direction, to compare retransmissions with them.
    pub history: usize,
    /// Bytes held by all directions. Beyond it, the least recently active ones let go of theirs.
    pub max_memory: usize,
}

impl Default for TcpLimits {
    fn default() -> Self {
        Self { max_streams: 1 << 17, max_pending: 1 << 20, history: 64 << 10, max_memory: 64 << 20 }
    }
}

/// Contiguous bytes brought by one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Chunk<'a> {
    /// Position in the stream. Chunks and gaps follow each other exactly.
    pub offset: u64,
    /// Bytes.
    pub data: &'a [u8],
    /// Packet that brought them.
    pub packet: u64,
    /// Capture time of that packet, which may be earlier than that of the previous chunk.
    pub timestamp: Timestamp,
}

/// Why bytes are missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GapReason {
    /// The packet was captured, but not all of its payload.
    NotCaptured,
    /// Too much data was waiting behind the hole in this direction.
    PendingLimit,
    /// Memory was needed for other streams.
    MemoryLimit,
    /// The stream was given up to follow another one.
    StreamLimit,
    /// The caller ended the stream.
    Finished,
}

/// What happened in a stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEventKind<'a> {
    /// First segment. Without SYN, the capture began mid-stream, and offset 0 is the first byte
    /// seen instead of the first byte sent. Comes again if another SYN replaces the first one
    /// before any data: offset 0 then follows the new SYN.
    Started {
        /// The SYN was seen, or the SYN-ACK that answers it: offset 0 is the first byte sent.
        syn: bool,
    },
    /// Next bytes of the stream.
    Data(Chunk<'a>),
    /// Bytes that will never be delivered. What follows must not be glued to what precedes.
    Gap {
        /// Position in the stream.
        offset: u64,
        /// Missing bytes.
        len: u64,
        /// Reason.
        reason: GapReason,
    },
    /// Some bytes came again. The first ones received were kept.
    Overlap {
        /// Packet that brought them again.
        packet: u64,
        /// Bytes concerned.
        overlap: Overlap,
    },
    /// One byte just before the expected one, unlike the byte already received: a keep-alive
    /// probe with a garbage byte (RFC 9293, section 3.8.4).
    KeepAlive {
        /// Packet.
        packet: u64,
    },
    /// Bytes before the first segment seen of a stream captured from the middle, or before the
    /// first byte of a connection. They are ignored.
    BeforeStart {
        /// Packet.
        packet: u64,
        /// Number of bytes.
        len: u64,
    },
    /// The segment is too far from the expected sequence number. It is ignored.
    OutOfWindow {
        /// Packet.
        packet: u64,
    },
    /// A SYN contradicts the one that started the stream. It is ignored.
    ConflictingSyn {
        /// Packet.
        packet: u64,
    },
    /// Every byte up to the FIN was delivered or reported missing.
    Finished,
    /// The sender reset the connection. Data behind a hole is still kept, as the RST may be
    /// forged.
    Reset {
        /// Packet.
        packet: u64,
    },
    /// The stream was given up to follow another one. If it goes on, it starts again from
    /// offset 0, as a stream captured from the middle.
    Abandoned,
}

/// Event of one direction of a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamEvent<'a> {
    /// Conversation.
    pub conversation: ConversationId,
    /// Direction of the data.
    pub direction: Direction,
    /// What happened.
    pub kind: StreamEventKind<'a>,
}

type Key = (ConversationId, Direction);

/// Caller's function, with the stream it is told about.
struct Output<'s> {
    key: Key,
    sink: &'s mut dyn FnMut(StreamEvent<'_>),
}

impl Output<'_> {
    fn emit(&mut self, kind: StreamEventKind<'_>) {
        let (conversation, direction) = self.key;
        (self.sink)(StreamEvent { conversation, direction, kind });
    }
}

#[derive(Default)]
struct Stream {
    /// Rank of the last activity.
    tick: u64,
    isn: Option<u32>,
    /// Offset and sequence number of the next byte to deliver.
    next: u64,
    next_seq: u32,
    /// Last bytes delivered, up to `next`, without any gap.
    history: VecDeque<u8>,
    pending: Pieces,
    /// Offset of the FIN.
    fin: Option<u64>,
    finished: bool,
}

impl Stream {
    fn cost(&self) -> usize {
        self.history.capacity().saturating_add(self.pending.cost())
    }

    fn accept(&mut self, segment: &TcpSegment<'_>, limits: &TcpLimits, out: &mut Output<'_>) {
        let TcpHeader { seq, flags, .. } = segment.header;
        let packet = segment.number;
        let syn = flags.contains(TcpFlags::SYN);
        // The SYN takes one sequence number, before the data.
        let data_seq = if syn { seq.wrapping_add(1) } else { seq };
        if syn && self.isn != Some(seq) {
            if self.isn.is_some() {
                if self.next > 0 || !self.pending.is_empty() {
                    return out.emit(StreamEventKind::ConflictingSyn { packet });
                }
                self.next_seq = data_seq;
                self.fin = None;
                out.emit(StreamEventKind::Started { syn });
            }
            self.isn = Some(seq);
        }

        let distance = data_seq.wrapping_sub(self.next_seq).cast_signed();
        let wire_len = u64::from(segment.wire_len).max(pieces::len(segment.payload));
        if u64::from(distance.unsigned_abs()).saturating_add(wire_len) > MAX_WINDOW {
            return out.emit(StreamEventKind::OutOfWindow { packet });
        }
        if flags.contains(TcpFlags::RST) {
            // The payload of an RST, if any, is a diagnostic text (RFC 9293, section 3.10.7.4).
            return out.emit(StreamEventKind::Reset { packet });
        }
        let probe = distance == -1 && wire_len == 1 && !syn && !flags.contains(TcpFlags::FIN);
        // Bytes of the segment that precede offset 0.
        let mut before = 0;
        let start = if distance >= 0 {
            self.next.saturating_add(distance.unsigned_abs().into())
        } else {
            let back = u64::from(distance.unsigned_abs());
            before = back.saturating_sub(self.next).min(wire_len);
            self.next.saturating_sub(back)
        };
        if before > 0 {
            out.emit(if probe {
                StreamEventKind::KeepAlive { packet }
            } else {
                StreamEventKind::BeforeStart { packet, len: before }
            });
        }

        let origin = Origin { packet, timestamp: segment.timestamp };
        let bytes = Content::Bytes(segment.payload).part(before, u64::MAX);
        let missing = Content::Missing(wire_len - before.max(pieces::len(segment.payload)));
        let end = start.saturating_add(wire_len - before);
        if flags.contains(TcpFlags::FIN) && self.fin.is_none() {
            self.fin = Some(end);
        }
        self.insert(start, bytes, origin, probe, limits, out);
        self.insert(start.saturating_add(bytes.len()), missing, origin, probe, limits, out);
        while self.pending.cost() > limits.max_pending {
            self.skip_hole(GapReason::PendingLimit, limits, out);
        }
        self.check_end(out);
    }

    fn insert(
        &mut self,
        offset: u64,
        content: Content<'_>,
        origin: Origin,
        probe: bool,
        limits: &TcpLimits,
        out: &mut Output<'_>,
    ) {
        let end = offset.saturating_add(content.len());
        if offset < self.next && offset < end {
            let to = end.min(self.next);
            let overlap = self.compare(offset, content.part(0, to - offset));
            let packet = origin.packet;
            out.emit(if probe && overlap.content == OverlapContent::Different {
                StreamEventKind::KeepAlive { packet }
            } else {
                StreamEventKind::Overlap { packet, overlap }
            });
        }
        if end <= self.next {
            return;
        }
        let start = offset.max(self.next);
        let content = content.part(start - offset, u64::MAX);
        // Common case: the bytes go straight to the caller.
        if start == self.next && self.pending.is_empty() {
            return self.deliver(content, origin, limits, out);
        }
        if let Some(overlap) = self.pending.insert(start, content, origin) {
            out.emit(StreamEventKind::Overlap { packet: origin.packet, overlap });
        }
        self.deliver_pending(limits, out);
    }

    /// Compares bytes that end at `next` at most with those already delivered.
    fn compare(&self, offset: u64, content: Content<'_>) -> Overlap {
        let len = content.len();
        let kept = u64::try_from(self.history.len()).unwrap_or(0);
        let history_start = self.next.saturating_sub(kept);
        let Content::Bytes(bytes) = content.part(history_start.saturating_sub(offset), len) else {
            return Overlap { offset, len, content: OverlapContent::Unknown };
        };
        let skip = usize::try_from(offset.saturating_sub(history_start)).unwrap_or(usize::MAX);
        let same = self.history.iter().skip(skip).zip(bytes).all(|(old, new)| old == new);
        let content = match (same, offset >= history_start) {
            (false, _) => OverlapContent::Different,
            (true, true) => OverlapContent::Identical,
            (true, false) => OverlapContent::Unknown,
        };
        Overlap { offset, len, content }
    }

    /// Hands over the content placed at `next`.
    fn deliver(
        &mut self,
        content: Content<'_>,
        origin: Origin,
        limits: &TcpLimits,
        out: &mut Output<'_>,
    ) {
        let offset = self.next;
        match content {
            Content::Bytes([]) | Content::Missing(0) => {}
            Content::Bytes(data) => {
                let Origin { packet, timestamp } = origin;
                out.emit(StreamEventKind::Data(Chunk { offset, data, packet, timestamp }));
                self.remember(data, limits.history);
                self.advance(pieces::len(data));
            }
            Content::Missing(len) => self.skip(len, GapReason::NotCaptured, out),
        }
    }

    fn deliver_pending(&mut self, limits: &TcpLimits, out: &mut Output<'_>) {
        while self.pending.first_offset() == Some(self.next) {
            let Some((_, piece)) = self.pending.pop_first() else { break };
            self.deliver(piece.content(), piece.origin, limits, out);
        }
    }

    fn remember(&mut self, data: &[u8], max: usize) {
        let keep = data.get(data.len().saturating_sub(max)..).unwrap_or_default();
        let excess = (self.history.len() + keep.len()).saturating_sub(max);
        self.history.drain(..excess.min(self.history.len()));
        self.history.extend(keep);
    }

    fn advance(&mut self, len: u64) {
        self.next = self.next.saturating_add(len);
        let low = u32::try_from(len & u64::from(u32::MAX)).unwrap_or(0);
        self.next_seq = self.next_seq.wrapping_add(low);
    }

    fn skip(&mut self, len: u64, reason: GapReason, out: &mut Output<'_>) {
        out.emit(StreamEventKind::Gap { offset: self.next, len, reason });
        self.history.clear();
        self.advance(len);
    }

    /// Gives up the bytes missing before the first pending piece.
    fn skip_hole(&mut self, reason: GapReason, limits: &TcpLimits, out: &mut Output<'_>) {
        if let Some(first) = self.pending.first_offset() {
            self.skip(first.saturating_sub(self.next), reason, out);
            self.deliver_pending(limits, out);
        }
    }

    fn check_end(&mut self, out: &mut Output<'_>) {
        if !self.finished && self.fin.is_some_and(|fin| self.next >= fin) {
            self.finished = true;
            out.emit(StreamEventKind::Finished);
        }
    }

    /// Delivers what is pending and frees the memory. The stream can go on.
    fn release(&mut self, reason: GapReason, limits: &TcpLimits, out: &mut Output<'_>) {
        while !self.pending.is_empty() {
            self.skip_hole(reason, limits, out);
        }
        self.history = VecDeque::new();
        self.check_end(out);
    }

    /// Same, for a stream that will not go on: bytes missing before the FIN are lost too.
    fn end(&mut self, reason: GapReason, limits: &TcpLimits, out: &mut Output<'_>) {
        self.release(reason, limits, out);
        if let Some(fin) = self.fin.filter(|&fin| fin > self.next) {
            self.skip(fin - self.next, reason, out);
            self.check_end(out);
        }
    }
}

/// Puts the bytes of TCP streams in order.
///
/// Bytes in order are handed over at once, without a copy; the others wait for the hole before
/// them to be filled. The first data received wins over any later version of the same bytes.
///
/// Conversations come from a [`crate::ConversationTable`], which decides where a connection
/// starts when ports are reused.
#[derive(Default)]
pub struct TcpReassembler {
    limits: TcpLimits,
    streams: HashMap<Key, Stream>,
    /// Every stream, least recently active first.
    order: BTreeMap<u64, Key>,
    /// Among them, those that hold memory.
    holders: BTreeMap<u64, Key>,
    next_tick: u64,
    memory: usize,
}

impl TcpReassembler {
    /// Creates an empty reassembler.
    pub fn new(limits: TcpLimits) -> Self {
        Self { limits, ..Self::default() }
    }
    /// Bytes held for all streams; at most `max_memory` between two calls. The fixed state of
    /// each stream comes in addition, and is bounded by `max_streams`.
    pub fn memory(&self) -> usize {
        self.memory
    }
    /// Directions being followed.
    pub fn streams(&self) -> usize {
        self.streams.len()
    }
    /// Adds one segment, sent by the side that `direction` starts from. `sink` receives what
    /// it makes available. Limits can make it receive events of other conversations.
    pub fn push(
        &mut self,
        conversation: ConversationId,
        direction: Direction,
        segment: &TcpSegment<'_>,
        sink: &mut dyn FnMut(StreamEvent<'_>),
    ) {
        let key = (conversation, direction);
        self.start_from_answer((conversation, direction.reverse()), segment.header, sink);
        if !self.streams.contains_key(&key) && !self.start(key, segment, sink) {
            return;
        }
        let Some(stream) = self.streams.get_mut(&key) else { return };
        let before = stream.cost();
        stream.accept(segment, &self.limits, &mut Output { key, sink });
        let after = stream.cost();
        self.memory = self.memory.saturating_sub(before).saturating_add(after);

        let old = std::mem::replace(&mut stream.tick, self.next_tick);
        self.order.remove(&old);
        self.order.insert(self.next_tick, key);
        if before > 0 {
            self.holders.remove(&old);
        }
        if after > 0 {
            self.holders.insert(self.next_tick, key);
        }
        self.next_tick = self.next_tick.wrapping_add(1);

        while self.memory > self.limits.max_memory {
            let Some((_, key)) = self.holders.pop_first() else { break };
            let Some(stream) = self.streams.get_mut(&key) else { continue };
            self.memory = self.memory.saturating_sub(stream.cost());
            stream.release(GapReason::MemoryLimit, &self.limits, &mut Output { key, sink });
        }
    }
    /// Ends both directions of a conversation, and forgets them.
    pub fn finish_conversation(
        &mut self,
        conversation: ConversationId,
        sink: &mut dyn FnMut(StreamEvent<'_>),
    ) {
        for direction in [Direction::AToB, Direction::BToA] {
            self.remove((conversation, direction), GapReason::Finished, sink);
        }
    }
    /// Ends every stream, for the end of the capture.
    pub fn finish(&mut self, sink: &mut dyn FnMut(StreamEvent<'_>)) {
        while let Some((_, key)) = self.order.pop_first() {
            self.remove(key, GapReason::Finished, sink);
        }
    }

    /// Creates the stream, unless the segment has nothing to follow. False without a stream.
    fn start(
        &mut self,
        key: Key,
        segment: &TcpSegment<'_>,
        sink: &mut dyn FnMut(StreamEvent<'_>),
    ) -> bool {
        let TcpHeader { seq, flags, .. } = segment.header;
        let syn = flags.contains(TcpFlags::SYN);
        if flags.contains(TcpFlags::RST) {
            let packet = segment.number;
            Output { key, sink }.emit(StreamEventKind::Reset { packet });
            return false;
        }
        if !syn && !flags.contains(TcpFlags::FIN) && segment.wire_len == 0 {
            return false;
        }
        while self.streams.len() >= self.limits.max_streams.max(1) {
            let Some((_, oldest)) = self.order.pop_first() else { break };
            self.remove(oldest, GapReason::StreamLimit, sink);
            Output { key: oldest, sink }.emit(StreamEventKind::Abandoned);
        }
        let first = if syn { seq.wrapping_add(1) } else { seq };
        self.create(key, syn.then_some(seq), first, sink);
        true
    }

    /// A SYN-ACK tells where the other direction starts, even if its SYN was not captured or
    /// went to the previous conversation. Never evicts another stream for it.
    fn start_from_answer(
        &mut self,
        key: Key,
        header: TcpHeader,
        sink: &mut dyn FnMut(StreamEvent<'_>),
    ) {
        if header.flags.contains(TcpFlags::SYN | TcpFlags::ACK)
            && !header.flags.contains(TcpFlags::RST)
            && self.streams.len() < self.limits.max_streams
            && !self.streams.contains_key(&key)
        {
            self.create(key, Some(header.ack.wrapping_sub(1)), header.ack, sink);
        }
    }

    fn create(
        &mut self,
        key: Key,
        isn: Option<u32>,
        next_seq: u32,
        sink: &mut dyn FnMut(StreamEvent<'_>),
    ) {
        Output { key, sink }.emit(StreamEventKind::Started { syn: isn.is_some() });
        let tick = self.next_tick;
        self.next_tick = tick.wrapping_add(1);
        self.order.insert(tick, key);
        let stream = Stream { tick, isn, next_seq, ..Stream::default() };
        self.streams.insert(key, stream);
    }

    fn remove(&mut self, key: Key, reason: GapReason, sink: &mut dyn FnMut(StreamEvent<'_>)) {
        let Some(mut stream) = self.streams.remove(&key) else { return };
        self.order.remove(&stream.tick);
        self.holders.remove(&stream.tick);
        self.memory = self.memory.saturating_sub(stream.cost());
        stream.end(reason, &self.limits, &mut Output { key, sink });
    }
}
