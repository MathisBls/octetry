//! TCP stream reassembly.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

use octetry_core::Timestamp;
use octetry_reassembly::{
    ConversationId, Direction, GapReason, OverlapContent, Recorded, StreamEvent, StreamEventKind,
    StreamRecorder, TcpFlags, TcpHeader, TcpLimits, TcpReassembler, TcpSegment,
};

const NONE: TcpFlags = TcpFlags(0);
const SYN: TcpFlags = TcpFlags::SYN;
const FIN: TcpFlags = TcpFlags::FIN;
const RST: TcpFlags = TcpFlags::RST;
const A: Direction = Direction::AToB;

/// Owned event, short enough to be compared in a test.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Started(bool),
    /// Offset, bytes, packet.
    Data(u64, Vec<u8>, u64),
    Gap(u64, u64, GapReason),
    /// Packet, offset, length, content.
    Overlap(u64, u64, u64, OverlapContent),
    KeepAlive,
    BeforeStart(u64),
    OutOfWindow,
    ConflictingSyn,
    Finished,
    Reset,
    Abandoned,
}

fn owned(kind: StreamEventKind<'_>) -> Event {
    match kind {
        StreamEventKind::Started { syn } => Event::Started(syn),
        StreamEventKind::Data(c) => Event::Data(c.offset, c.data.to_vec(), c.packet),
        StreamEventKind::Gap { offset, len, reason } => Event::Gap(offset, len, reason),
        StreamEventKind::Overlap { packet, overlap } => {
            Event::Overlap(packet, overlap.offset, overlap.len, overlap.content)
        }
        StreamEventKind::KeepAlive { .. } => Event::KeepAlive,
        StreamEventKind::BeforeStart { len, .. } => Event::BeforeStart(len),
        StreamEventKind::OutOfWindow { .. } => Event::OutOfWindow,
        StreamEventKind::ConflictingSyn { .. } => Event::ConflictingSyn,
        StreamEventKind::Finished => Event::Finished,
        StreamEventKind::Reset { .. } => Event::Reset,
        StreamEventKind::Abandoned => Event::Abandoned,
    }
}

fn data(offset: u64, bytes: &[u8], packet: u64) -> Event {
    Event::Data(offset, bytes.to_vec(), packet)
}

fn segment(number: u64, seq: u32, flags: TcpFlags, payload: &[u8]) -> TcpSegment<'_> {
    TcpSegment {
        number,
        timestamp: Timestamp { secs: number.cast_signed(), nanos: 0 },
        header: TcpHeader { seq, ack: 0, flags },
        payload,
        wire_len: u32::try_from(payload.len()).unwrap(),
    }
}

struct Test {
    reassembler: TcpReassembler,
    number: u64,
}

impl Test {
    fn new(limits: TcpLimits) -> Self {
        Self { reassembler: TcpReassembler::new(limits), number: 0 }
    }
    /// Stream started by a SYN, so that `seq` is the sequence number of its first byte.
    fn started(seq: u32) -> Self {
        let mut test = Self::new(TcpLimits::default());
        assert_eq!(test.push(seq.wrapping_sub(1), SYN, b""), [Event::Started(true)]);
        test
    }
    /// The SYN of `started` is packet 1.
    fn push(&mut self, seq: u32, flags: TcpFlags, payload: &[u8]) -> Vec<Event> {
        self.number += 1;
        let events = self.push_to(0, &segment(self.number, seq, flags, payload));
        events.into_iter().map(|(_, event)| event).collect()
    }
    fn push_to(&mut self, id: u32, segment: &TcpSegment<'_>) -> Vec<(u32, Event)> {
        let mut events = Vec::new();
        self.reassembler.push(ConversationId(id), A, segment, &mut |event| {
            events.push((event.conversation.0, owned(event.kind)));
        });
        events
    }
    fn finish(&mut self) -> Vec<Event> {
        let mut events = Vec::new();
        self.reassembler.finish(&mut |event| events.push(owned(event.kind)));
        assert_eq!((self.reassembler.memory(), self.reassembler.streams()), (0, 0));
        events
    }
}

#[test]
fn in_order() {
    let mut test = Test::started(100);
    assert_eq!(test.push(100, NONE, b"abc"), [data(0, b"abc", 2)]);
    assert_eq!(test.push(103, NONE, b""), []);
    assert_eq!(test.push(103, FIN, b"de"), [data(3, b"de", 4), Event::Finished]);
    assert_eq!(test.push(105, FIN, b""), []);
    assert_eq!(test.finish(), []);
}

#[test]
fn out_of_order_segments_wait() {
    let mut test = Test::started(100);
    assert_eq!(test.push(106, FIN, b"gh"), []);
    assert_eq!(test.push(103, NONE, b"def"), []);
    assert!(test.reassembler.memory() > 5);
    let expected = [data(0, b"abc", 4), data(3, b"def", 3), data(6, b"gh", 2), Event::Finished];
    assert_eq!(test.push(100, NONE, b"abc"), expected);
}

/// Every order of five segments, one of which overlaps two others, around the wraparound.
#[test]
fn every_permutation_gives_the_same_bytes() {
    let text = b"the quick brown fox";
    let parts = [(0, 4), (4, 10), (8, 13), (10, 16), (16, 19)];
    let mut order = [0, 1, 2, 3, 4];
    let mut count = 0;
    permutations(&mut order, 0, &mut |order| {
        count += 1;
        for first in [1u32, u32::MAX - 9, 0u32.wrapping_sub(19)] {
            let mut test = Test::started(first);
            let mut events = Vec::new();
            for &i in order {
                let (from, to) = parts[i];
                let seq = first.wrapping_add(u32::try_from(from).unwrap());
                let flags = if to == text.len() { FIN } else { NONE };
                events.extend(test.push(seq, flags, &text[from..to]));
            }
            let mut bytes: Vec<u8> = Vec::new();
            for event in &events {
                match event {
                    Event::Data(offset, data, _) => {
                        assert_eq!(*offset, u64::try_from(bytes.len()).unwrap());
                        bytes.extend(data);
                    }
                    Event::Overlap(_, _, _, content) => {
                        assert_eq!(*content, OverlapContent::Identical);
                    }
                    Event::Finished => {}
                    other => panic!("{other:?}"),
                }
            }
            assert_eq!(bytes, text);
            assert_eq!(events.iter().filter(|e| **e == Event::Finished).count(), 1);
            assert_eq!(test.finish(), []);
        }
    });
    assert_eq!(count, 120);
}

fn permutations(items: &mut [usize; 5], from: usize, visit: &mut impl FnMut(&[usize; 5])) {
    if from == items.len() {
        return visit(items);
    }
    for i in from..items.len() {
        items.swap(from, i);
        permutations(items, from + 1, visit);
        items.swap(from, i);
    }
}

#[test]
fn retransmissions_are_compared_with_delivered_data() {
    use OverlapContent::{Different, Identical};
    let mut test = Test::started(100);
    test.push(100, NONE, b"GET /good");
    assert_eq!(test.push(100, NONE, b"GET /good"), [Event::Overlap(3, 0, 9, Identical)]);
    assert_eq!(test.push(104, NONE, b"/evil"), [Event::Overlap(4, 4, 5, Different)]);
    // Partly new: only the new part is delivered.
    let expected = [Event::Overlap(5, 5, 4, Identical), data(9, b"!!", 5)];
    assert_eq!(test.push(105, NONE, b"good!!"), expected);
}

#[test]
fn first_data_wins_among_pending_segments() {
    let mut test = Test::started(0);
    test.push(4, NONE, b"BBBB");
    let overlap = Event::Overlap(3, 4, 4, OverlapContent::Different);
    assert_eq!(test.push(2, NONE, b"xxxxxxxx"), [overlap]);
    let expected = [data(0, b"AA", 4), data(2, b"xx", 3), data(4, b"BBBB", 2), data(8, b"xx", 3)];
    assert_eq!(test.push(0, NONE, b"AA"), expected);
}

#[test]
fn old_data_cannot_be_compared_forever() {
    let mut test = Test::new(TcpLimits { history: 4, ..TcpLimits::default() });
    test.push(99, SYN, b"");
    test.push(100, NONE, b"abcdef");
    test.push(106, NONE, b"gh");
    let mut overlap = |seq, bytes: &[u8]| match test.push(seq, NONE, bytes)[..] {
        [Event::Overlap(_, _, _, content)] => content,
        ref other => panic!("{other:?}"),
    };
    assert_eq!(overlap(104, b"efgh"), OverlapContent::Identical);
    assert_eq!(overlap(100, b"abcd"), OverlapContent::Unknown);
    assert_eq!(overlap(102, b"cdef"), OverlapContent::Unknown);
    assert_eq!(overlap(102, b"cdeX"), OverlapContent::Different);
}

#[test]
fn keep_alive_is_not_an_attack() {
    let mut test = Test::started(100);
    test.push(100, NONE, b"abc");
    assert_eq!(test.push(102, NONE, b"\0"), [Event::KeepAlive]);
    assert_eq!(test.push(102, NONE, b""), []);
    // Before anything was sent.
    assert_eq!(Test::started(100).push(99, NONE, b"\0"), [Event::KeepAlive]);
}

#[test]
fn capture_from_the_middle() {
    let mut test = Test::new(TcpLimits::default());
    // Neither an ACK nor an RST alone is worth a stream.
    assert_eq!(test.push(50, TcpFlags::ACK, b""), []);
    assert_eq!(test.push(50, RST, b""), [Event::Reset]);
    assert_eq!(test.reassembler.streams(), 0);
    let expected = [Event::Started(false), data(0, b"abc", 3)];
    assert_eq!(test.push(0, NONE, b"abc"), expected);
    // Bytes sent before those, across the wraparound.
    assert_eq!(test.push(u32::MAX - 1, NONE, b"yz"), [Event::BeforeStart(2)]);
    let expected = [
        Event::BeforeStart(1),
        Event::Overlap(5, 0, 3, OverlapContent::Identical),
        data(3, b"d", 5),
    ];
    assert_eq!(test.push(u32::MAX, NONE, b"zabcd"), expected);
}

#[test]
fn gaps_are_reported_at_the_end() {
    let mut test = Test::started(0);
    test.push(0, NONE, b"ab");
    test.push(5, NONE, b"fg");
    // The last bytes before the FIN are missing too.
    test.push(9, FIN, b"");
    let expected = [
        Event::Gap(2, 3, GapReason::Finished),
        data(5, b"fg", 3),
        Event::Gap(7, 2, GapReason::Finished),
        Event::Finished,
    ];
    assert_eq!(test.finish(), expected);
}

#[test]
fn payload_cut_by_the_capture_is_a_gap() {
    let mut test = Test::started(0);
    let cut = |number, seq, payload, wire_len| TcpSegment {
        wire_len,
        ..segment(number, seq, NONE, payload)
    };
    let events = test.push_to(0, &cut(2, 0, b"abc", 10));
    let gap = Event::Gap(3, 7, GapReason::NotCaptured);
    assert_eq!(events, [(0, data(0, b"abc", 2)), (0, gap)]);
    // The next segment is delivered at once, not held behind the hole.
    test.number = 2;
    assert_eq!(test.push(10, NONE, b"next"), [data(10, b"next", 3)]);
    // Out of order as well.
    assert_eq!(test.push_to(0, &cut(4, 16, b"x", 3)), []);
    let expected = [
        (0, data(14, b"..", 5)),
        (0, data(16, b"x", 4)),
        (0, Event::Gap(17, 2, GapReason::NotCaptured)),
    ];
    assert_eq!(test.push_to(0, &segment(5, 14, NONE, b"..")), expected);
}

#[test]
fn reset_does_not_hide_what_follows() {
    let mut test = Test::started(0);
    test.push(0, NONE, b"ab");
    assert_eq!(test.push(2, RST, b"diagnostic"), [Event::Reset]);
    assert_eq!(test.push(2, NONE, b"cd"), [data(2, b"cd", 4)]);
    // A blind reset is told apart.
    assert_eq!(test.push(1 << 31, RST, b""), [Event::OutOfWindow]);
}

#[test]
fn sequence_numbers_out_of_reach() {
    let mut test = Test::started(0);
    test.push(0, NONE, b"ab");
    assert_eq!(test.push(0x4000_0002, NONE, b"x"), [Event::OutOfWindow]);
    assert_eq!(test.push(0x8000_0002, NONE, b"x"), [Event::OutOfWindow]);
    assert_eq!(test.push(0xB000_0000, NONE, b"x"), [Event::OutOfWindow]);
    assert_eq!(test.push(0x4000_0001, NONE, b"x"), []);
    assert_eq!(test.push(2, NONE, b"cd"), [data(2, b"cd", 7)]);
}

#[test]
fn syn_with_data_and_repeated_syn() {
    let mut test = Test::new(TcpLimits::default());
    // RFC 7413: the data follows the SYN.
    assert_eq!(test.push(9, SYN, b"ab"), [Event::Started(true), data(0, b"ab", 1)]);
    let again = Event::Overlap(2, 0, 2, OverlapContent::Identical);
    assert_eq!(test.push(9, SYN, b"ab"), [again]);
    assert_eq!(test.push(500, SYN, b""), [Event::ConflictingSyn]);
    assert_eq!(test.push(12, NONE, b"cd"), [data(2, b"cd", 4)]);
    // Without data in between, a second attempt replaces the first one.
    let mut test = Test::started(100);
    assert_eq!(test.push(5000, SYN, b""), [Event::Started(true)]);
    assert_eq!(test.push(5001, NONE, b"ab"), [data(0, b"ab", 3)]);
}

#[test]
fn pending_limit_gives_up_the_hole() {
    let max_pending = 2000;
    let mut test = Test::new(TcpLimits { max_pending, ..TcpLimits::default() });
    test.push(u32::MAX, SYN, b"");
    let mut events = Vec::new();
    for i in 1..=5 {
        events.extend(test.push(i * 500, NONE, &[b'x'; 500]));
    }
    assert_eq!(events[0], Event::Gap(0, 500, GapReason::PendingLimit));
    assert!(events[1..].iter().all(|event| matches!(event, Event::Data(..))));
    // What was given up comes too late.
    let late = test.push(0, NONE, &[b'x'; 500]);
    assert_eq!(late, [Event::Overlap(7, 0, 500, OverlapContent::Unknown)]);
}

#[test]
fn memory_limit_releases_the_least_recent_stream() {
    let max_memory = 4000;
    let mut test = Test::new(TcpLimits { max_memory, history: 0, ..TcpLimits::default() });
    for id in 0..3 {
        test.push_to(id, &segment(1, u32::MAX, SYN, b""));
        assert_eq!(test.push_to(id, &segment(2, 10, NONE, &[b'x'; 1000])), []);
    }
    // Stream 0 becomes recent, so stream 1 pays.
    let events = test.push_to(0, &segment(3, 2000, NONE, &[b'y'; 1000]));
    assert!(test.reassembler.memory() <= max_memory);
    let expected =
        [(1, Event::Gap(0, 10, GapReason::MemoryLimit)), (1, data(10, &[b'x'; 1000], 2))];
    assert_eq!(events, expected);
    // It goes on from where it was.
    let next = test.push_to(1, &segment(4, 1010, NONE, b"next"));
    assert_eq!(next, [(1, data(1010, b"next", 4))]);
}

#[test]
fn stream_limit_abandons_the_least_recent_stream() {
    let mut test = Test::new(TcpLimits { max_streams: 2, ..TcpLimits::default() });
    test.push_to(0, &segment(1, 0, NONE, b"a"));
    test.push_to(1, &segment(2, 0, NONE, b"a"));
    test.push_to(1, &segment(3, 5, NONE, b"b"));
    test.push_to(0, &segment(4, 1, NONE, b"b"));
    let expected = [
        (1, Event::Gap(1, 4, GapReason::StreamLimit)),
        (1, data(5, b"b", 3)),
        (1, Event::Abandoned),
        (2, Event::Started(false)),
        (2, data(0, b"a", 5)),
    ];
    assert_eq!(test.push_to(2, &segment(5, 0, NONE, b"a")), expected);
    assert_eq!(test.reassembler.streams(), 2);
}

#[test]
fn zero_limits_still_work() {
    let limits = TcpLimits { max_streams: 0, max_pending: 0, history: 0, max_memory: 0 };
    let mut test = Test::new(limits);
    test.push(0, SYN, b"");
    assert_eq!(test.push(1, NONE, b"ab"), [data(0, b"ab", 2)]);
    let gap = Event::Gap(2, 1, GapReason::PendingLimit);
    assert_eq!(test.push(4, NONE, b"d"), [gap, data(3, b"d", 3)]);
    assert_eq!(test.reassembler.memory(), 0);
}

#[test]
fn finish_one_conversation() {
    let mut test = Test::new(TcpLimits::default());
    for id in 0..2 {
        test.push_to(id, &segment(1, 0, SYN, b""));
        test.push_to(id, &segment(2, 2, NONE, b"b"));
    }
    let mut ids = Vec::new();
    test.reassembler.finish_conversation(ConversationId(1), &mut |event| {
        ids.push(event.conversation.0);
    });
    assert_eq!(ids, [1, 1]);
    assert_eq!(test.reassembler.streams(), 1);
}

#[test]
fn recorder_keeps_both_directions() {
    let mut reassembler = TcpReassembler::default();
    let mut recorder = StreamRecorder::new(10_000);
    let mut sink = |event: StreamEvent<'_>| recorder.record(&event);
    let id = ConversationId(0);
    reassembler.push(id, A, &segment(1, 0, NONE, b"ask"), &mut sink);
    reassembler.push(id, Direction::BToA, &segment(2, 0, NONE, b"answer"), &mut sink);
    reassembler.push(id, A, &segment(3, 0, NONE, b"ASK"), &mut sink);
    reassembler.push(id, A, &segment(4, 5, NONE, b"more"), &mut sink);
    reassembler.finish(&mut sink);
    assert_eq!(recorder.items().len(), 4);
    assert_eq!(recorder.conflicts(), 1);
    assert_eq!(recorder.runs(A), [b"ask".to_vec(), b"more".to_vec()]);
    assert_eq!(recorder.runs(Direction::BToA), [b"answer".to_vec()]);
    assert!(matches!(&recorder.items()[1], Recorded::Data { packet: 2, offset: 0, .. }));
    assert!(!recorder.is_truncated());
}

#[test]
fn recorder_is_bounded() {
    let mut reassembler = TcpReassembler::default();
    let mut recorder = StreamRecorder::new(300);
    let mut sink = |event: StreamEvent<'_>| recorder.record(&event);
    for (seq, len) in [(0, 100), (100, 200), (300, 1)] {
        let payload = vec![0; len];
        let segment = segment(1, seq, NONE, &payload);
        reassembler.push(ConversationId(0), A, &segment, &mut sink);
    }
    // The last byte would fit, but the reader would not see that others are missing.
    assert_eq!(recorder.runs(A), [vec![0; 100]]);
    assert!(recorder.is_truncated());
}
