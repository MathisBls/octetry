//! Whole exchanges, through the conversation table and the reassembler.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

use octetry_core::{Address, Timestamp};
use octetry_reassembly::{
    ConversationId, ConversationTable, Direction, Endpoint, GapReason, Observation, PacketInfo,
    Recorded, StreamEventKind, StreamRecorder, TcpClose, TcpFlags, TcpHeader, TcpReassembler,
    TcpSegment, Traffic, Transport,
};
use std::collections::BTreeMap;

const SYN: u16 = 0x02;
const RST_ACK: u16 = 0x14;
const SYN_ACK: u16 = 0x12;
const ACK: u16 = 0x10;
const PSH_ACK: u16 = 0x18;

/// From the client, flags, sequence number, acknowledgment number, payload.
type Packet = (bool, u16, u32, u32, &'static [u8]);

struct Exchange {
    table: ConversationTable,
    recorders: BTreeMap<ConversationId, StreamRecorder>,
    /// Streams whose first byte is known.
    anchored: usize,
}

fn follow(packets: &[Packet]) -> Exchange {
    let mut table = ConversationTable::default();
    let mut streams = TcpReassembler::default();
    let mut recorders = BTreeMap::new();
    let mut anchored = 0;
    let client = Endpoint { address: Address::Ipv4([192, 168, 1, 10].into()), port: 50_000 };
    let server = Endpoint { address: Address::Ipv4([93, 184, 216, 34].into()), port: 80 };
    let mut sink = |event: octetry_reassembly::StreamEvent<'_>| {
        anchored += usize::from(event.kind == StreamEventKind::Started { syn: true });
        let recorder = recorders.entry(event.conversation);
        recorder.or_insert_with(|| StreamRecorder::new(10_000)).record(&event);
    };
    for (&(from_client, flags, seq, ack, payload), number) in packets.iter().zip(1..) {
        let header = TcpHeader { seq, ack, flags: TcpFlags(flags) };
        let timestamp = Timestamp { secs: number, nanos: 0 };
        let number = number.cast_unsigned();
        let wire_len = u32::try_from(payload.len()).unwrap();
        let (source, destination) = if from_client { (client, server) } else { (server, client) };
        let transport = Transport::TCP;
        let tcp = Some(header);
        let traffic = Traffic::packet(54 + wire_len);
        let info = PacketInfo { number, timestamp, source, destination, transport, traffic, tcp };
        let Observation::Tracked { id, direction, .. } = table.observe(&info) else { panic!() };
        let segment = TcpSegment { number, timestamp, header, payload, wire_len };
        streams.push(id, direction, &segment, &mut sink);
    }
    streams.finish(&mut sink);
    Exchange { table, recorders, anchored }
}

impl Exchange {
    /// Text of a conversation, `>` from its client and `<` from its server.
    fn dialogue(&self, id: u32) -> Vec<String> {
        let id = ConversationId(id);
        let client = self.table.get(id).unwrap().initiator;
        let text = |item: &Recorded| match item {
            Recorded::Data { direction, data, .. } => {
                let way = if *direction == client { '>' } else { '<' };
                format!("{way}{}", String::from_utf8_lossy(data))
            }
            Recorded::Gap { direction, len, .. } => {
                format!("{}[{len}]", if *direction == client { '>' } else { '<' })
            }
        };
        self.recorders[&id].dialogue().into_iter().map(text).collect()
    }
}

#[test]
fn capture_from_the_middle_starts_with_the_server() {
    let seen = follow(&[(false, PSH_ACK, 1000, 500, b"ab"), (true, ACK, 500, 1002, b"")]);
    let conversation = &seen.table.conversations()[0];
    assert_eq!(conversation.sender(conversation.initiator).port, 50_000);
    assert!(!conversation.initiator_known);
    assert_eq!(seen.dialogue(0), ["<ab"]);
}

#[test]
fn reused_ports_give_two_exchanges() {
    let (client, server) = (3_000_000_000, 2_500_000_000);
    let seen = follow(&[
        (true, SYN, 1000, 0, b""),
        (false, SYN_ACK, 2000, 1001, b""),
        (true, ACK, 1001, 2001, b""),
        (true, PSH_ACK, 1001, 2001, b"first"),
        (false, PSH_ACK, 2001, 1006, b"one"),
        (true, SYN, client, 0, b""),
        (false, SYN_ACK, server, client + 1, b""),
        (true, ACK, client + 1, server + 1, b""),
        (true, PSH_ACK, client + 1, server + 1, b"second"),
        (false, PSH_ACK, server + 1, client + 7, b"two"),
    ]);
    assert_eq!(seen.table.conversations().len(), 2);
    assert_eq!(seen.dialogue(0), [">first", "<one"]);
    assert_eq!(seen.dialogue(1), [">second", "<two"]);
    // The SYN-ACK gives the start of the client, whose SYN is in the previous conversation.
    assert_eq!(seen.anchored, 4);
    assert_eq!(seen.table.conversations()[0].tcp.unwrap().conflicting_syn(), 0);
}

#[test]
fn first_request_missing_after_the_syn_ack_is_a_gap() {
    let seen = follow(&[(false, SYN_ACK, 2000, 1001, b""), (true, PSH_ACK, 1006, 2001, b"next")]);
    assert_eq!(seen.dialogue(0), [">[5]", ">next"]);
}

#[test]
fn unanswered_reuse_is_visible() {
    let seen = follow(&[
        (true, SYN, 1000, 0, b""),
        (false, SYN_ACK, 2000, 1001, b""),
        (true, PSH_ACK, 1001, 2001, b"first"),
        (true, SYN, 3_000_000_000, 0, b""),
        (true, PSH_ACK, 3_000_000_001, 1, b"ignored"),
    ]);
    assert_eq!(seen.dialogue(0), [">first"]);
    assert_eq!(seen.table.conversations()[0].tcp.unwrap().conflicting_syn(), 1);
}

#[test]
fn refused_then_accepted() {
    let seen = follow(&[
        (true, SYN, 1000, 0, b""),
        (false, RST_ACK, 0, 1001, b""),
        (true, SYN, 1000, 0, b""),
        (false, SYN_ACK, 2000, 1001, b""),
        (true, ACK, 1001, 2001, b""),
        (true, PSH_ACK, 1001, 2001, b"ask"),
        (false, PSH_ACK, 2001, 1004, b"answer"),
    ]);
    assert_eq!(seen.table.conversations().len(), 1);
    let state = seen.table.conversations()[0].tcp.unwrap();
    assert_eq!((state.close(), state.handshake_seen()), (TcpClose::Open, true));
    assert_eq!(seen.dialogue(0), [">ask", "<answer"]);
}

#[test]
fn dialogue_keeps_questions_before_answers() {
    let seen = follow(&[
        (true, SYN, 1000, 0, b""),
        (false, SYN_ACK, 2000, 1001, b""),
        (true, PSH_ACK, 1001, 2001, b"Q1"),
        (false, PSH_ACK, 2001, 1003, b"A1"),
        // Q2 is missing.
        (false, PSH_ACK, 2003, 1005, b"A2"),
        (true, PSH_ACK, 1005, 2005, b"Q3"),
        (false, PSH_ACK, 2005, 1007, b"A3"),
        (true, PSH_ACK, 1007, 2007, b"Q4"),
        (false, PSH_ACK, 2007, 1009, b"A4"),
    ]);
    let expected = [">Q1", "<A1", "<A2", ">[2]", ">Q3", "<A3", ">Q4", "<A4"];
    assert_eq!(seen.dialogue(0), expected);
}

#[test]
fn dialogue_keeps_the_bytes_of_each_direction_in_order() {
    let seen = follow(&[
        (true, SYN, 0, 0, b""),
        (false, SYN_ACK, 0, 1, b""),
        (true, PSH_ACK, 3, 1, b"cd"),
        (false, ACK, 1, 1, b"early"),
        (true, PSH_ACK, 1, 1, b"ab"),
        (false, PSH_ACK, 6, 5, b"late"),
        // The end of the client is missing.
        (true, 0x11, 9, 10, b""),
    ]);
    assert_eq!(seen.dialogue(0), ["<early", ">ab", ">cd", "<late", ">[4]"]);
    let recorder = &seen.recorders[&ConversationId(0)];
    assert_eq!(recorder.dialogue().len(), recorder.items().len());
    let last = Recorded::Gap {
        direction: Direction::AToB,
        offset: 4,
        len: 4,
        reason: GapReason::Finished,
    };
    assert_eq!(recorder.dialogue().last(), Some(&&last));
}
