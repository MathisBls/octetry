use crate::{Direction, GapReason, OverlapContent, StreamEvent, StreamEventKind};
use octetry_core::Timestamp;

/// Element of a recorded conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Recorded {
    /// Bytes brought by one packet.
    Data {
        /// Direction.
        direction: Direction,
        /// Position in the stream of this direction.
        offset: u64,
        /// Bytes.
        data: Vec<u8>,
        /// Packet that brought them.
        packet: u64,
        /// Capture time of that packet.
        timestamp: Timestamp,
    },
    /// Missing bytes.
    Gap {
        /// Direction.
        direction: Direction,
        /// Position in the stream of this direction.
        offset: u64,
        /// Missing bytes.
        len: u64,
        /// Reason.
        reason: GapReason,
    },
}

/// Keeps the data of one conversation, both directions interleaved in order of delivery, to
/// display it. Give it the events of that conversation only.
#[derive(Debug)]
pub struct StreamRecorder {
    items: Vec<Recorded>,
    memory: usize,
    max_memory: usize,
    truncated: bool,
    conflicts: u64,
}

impl StreamRecorder {
    /// Creates a recorder that stops once it holds `max_memory` bytes.
    pub fn new(max_memory: usize) -> Self {
        Self { items: Vec::new(), memory: 0, max_memory, truncated: false, conflicts: 0 }
    }
    /// Records data, gaps and conflicting retransmissions; ignores the other events.
    pub fn record(&mut self, event: &StreamEvent<'_>) {
        let direction = event.direction;
        match event.kind {
            StreamEventKind::Data(chunk) if self.reserve(chunk.data.len()) => {
                self.items.push(Recorded::Data {
                    direction,
                    offset: chunk.offset,
                    data: chunk.data.to_vec(),
                    packet: chunk.packet,
                    timestamp: chunk.timestamp,
                });
            }
            StreamEventKind::Gap { offset, len, reason } if self.reserve(0) => {
                self.items.push(Recorded::Gap { direction, offset, len, reason });
            }
            StreamEventKind::Overlap { overlap, .. }
                if overlap.content == OverlapContent::Different =>
            {
                self.conflicts = self.conflicts.saturating_add(1);
            }
            _ => {}
        }
    }
    /// Once something was refused, nothing more is recorded: a hole would go unnoticed.
    fn reserve(&mut self, len: usize) -> bool {
        let needed = self.memory.saturating_add(len).saturating_add(size_of::<Recorded>());
        self.truncated |= needed > self.max_memory;
        if !self.truncated {
            self.memory = needed;
        }
        !self.truncated
    }
    /// Data and gaps, in order of delivery.
    pub fn items(&self) -> &[Recorded] {
        &self.items
    }
    /// Same elements in the order to read the exchange: by packet number between directions,
    /// each direction keeping the order of its bytes. A gap comes just before the data that
    /// follows it, or at the end without any. `items` would show everything that waited behind
    /// a hole after the other direction.
    pub fn dialogue(&self) -> Vec<&Recorded> {
        let mut a = self.ranked(Direction::AToB).into_iter().peekable();
        let mut b = self.ranked(Direction::BToA).into_iter().peekable();
        let mut dialogue = Vec::with_capacity(self.items.len());
        loop {
            let a_first = match (a.peek(), b.peek()) {
                (Some((a, _)), Some((b, _))) => a <= b,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => return dialogue,
            };
            let next = if a_first { a.next() } else { b.next() };
            dialogue.extend(next.map(|(_, item)| item));
        }
    }
    /// Elements of one direction with their packet number; a gap takes that of the next data.
    fn ranked(&self, direction: Direction) -> Vec<(u64, &Recorded)> {
        let mut rank = u64::MAX;
        let mut ranked = Vec::new();
        for item in self.items.iter().rev() {
            match item {
                Recorded::Data { direction: way, packet, .. } if *way == direction => {
                    rank = *packet;
                }
                Recorded::Gap { direction: way, .. } if *way == direction => {}
                _ => continue,
            }
            ranked.push((rank, item));
        }
        ranked.reverse();
        ranked
    }
    /// True if the end is missing because the limit was reached.
    pub fn is_truncated(&self) -> bool {
        self.truncated
    }
    /// Segments that carried other bytes than those already received.
    pub fn conflicts(&self) -> u64 {
        self.conflicts
    }
    /// Contiguous bytes of one direction, split at each gap.
    pub fn runs(&self, direction: Direction) -> Vec<Vec<u8>> {
        let mut runs = vec![Vec::new()];
        for item in &self.items {
            match item {
                Recorded::Data { direction: way, data, .. } if *way == direction => {
                    if let Some(run) = runs.last_mut() {
                        run.extend_from_slice(data);
                    }
                }
                Recorded::Gap { direction: way, .. } if *way == direction => runs.push(Vec::new()),
                _ => {}
            }
        }
        runs.retain(|run| !run.is_empty());
        runs
    }
}
