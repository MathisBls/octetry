//! Attribution of packets to conversations.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

use octetry_core::{Address, Timestamp};
use octetry_reassembly::{
    Conversation, ConversationId, ConversationLimits, ConversationTable, Direction, Endpoint,
    Observation, PacketInfo, TcpClose, TcpFlags, TcpHeader, Traffic, Transport,
};
use std::net::Ipv6Addr;

const SYN: TcpFlags = TcpFlags::SYN;
const ACK: TcpFlags = TcpFlags::ACK;
const FIN: TcpFlags = TcpFlags::FIN;
const RST: TcpFlags = TcpFlags::RST;

fn at(secs: i64) -> Timestamp {
    Timestamp { secs, nanos: 0 }
}

fn host(last: u8, port: u16) -> Endpoint {
    Endpoint { address: Address::Ipv4([10, 0, 0, last].into()), port }
}

struct Capture {
    table: ConversationTable,
    number: u64,
}

impl Capture {
    fn new(max_conversations: u32) -> Self {
        let table = ConversationTable::new(ConversationLimits { max_conversations });
        Self { table, number: 0 }
    }
    fn packet(&mut self, source: Endpoint, destination: Endpoint, transport: u8) -> Observation {
        self.observe(source, destination, Transport(transport), None)
    }
    fn observe(
        &mut self,
        source: Endpoint,
        destination: Endpoint,
        transport: Transport,
        tcp: Option<TcpHeader>,
    ) -> Observation {
        self.number += 1;
        self.table.observe(&PacketInfo {
            number: self.number,
            timestamp: at(self.number.cast_signed()),
            source,
            destination,
            transport,
            traffic: Traffic::packet(100),
            tcp,
        })
    }
    /// TCP between a client, `host(1, 5000)`, and a server, `host(2, 80)`.
    fn tcp(&mut self, from_client: bool, flags: TcpFlags, seq: u32, ack: u32) -> u32 {
        let (client, server) = (host(1, 5000), host(2, 80));
        let (from, to) = if from_client { (client, server) } else { (server, client) };
        id(self.observe(from, to, Transport::TCP, Some(TcpHeader { seq, ack, flags })))
    }
    fn get(&self, id: u32) -> &Conversation {
        self.table.get(ConversationId(id)).unwrap()
    }
    fn close(&self, id: u32) -> TcpClose {
        self.get(id).tcp.unwrap().close()
    }
    fn handshake(&mut self, client: u32, server: u32) {
        self.tcp(true, SYN, client, 0);
        self.tcp(false, SYN | ACK, server, client.wrapping_add(1));
        self.tcp(true, ACK, client.wrapping_add(1), server.wrapping_add(1));
    }
}

fn id(observation: Observation) -> u32 {
    match observation {
        Observation::Tracked { id, .. } => id.0,
        Observation::LimitReached => panic!("untracked"),
    }
}

#[test]
fn both_directions_share_a_conversation() {
    let mut capture = Capture::new(10);
    let (a, b) = (host(9, 53122), host(1, 53));
    let tracked =
        |direction, started| Observation::Tracked { id: ConversationId(0), direction, started };
    assert_eq!(capture.packet(a, b, 17), tracked(Direction::AToB, true));
    assert_eq!(capture.packet(b, a, 17), tracked(Direction::BToA, false));
    assert_eq!(capture.packet(a, b, 17), tracked(Direction::AToB, false));
    let seen = capture.get(0);
    assert_eq!((seen.a, seen.b, seen.transport), (a, b, Transport::UDP));
    assert_eq!(seen.a_to_b, Traffic { packets: 2, bytes: 200 });
    assert_eq!(seen.b_to_a, Traffic { packets: 1, bytes: 100 });
    assert_eq!((seen.first_packet, seen.first_seen, seen.last_seen), (1, at(1), at(3)));
    assert_eq!(seen.initiator, Direction::AToB);
    assert!(seen.tcp.is_none());
}

#[test]
fn ports_transports_and_families_are_distinct() {
    let mut capture = Capture::new(10);
    let v6 = |last| Endpoint { address: Address::Ipv6(Ipv6Addr::from([last; 16])), port: 1 };
    let mapped = |last| Endpoint {
        address: Address::Ipv6(std::net::Ipv4Addr::new(10, 0, 0, last).to_ipv6_mapped()),
        port: 1,
    };
    assert_eq!(id(capture.packet(host(1, 1), host(2, 1), 17)), 0);
    assert_eq!(id(capture.packet(host(1, 1), host(2, 2), 17)), 1);
    assert_eq!(id(capture.packet(host(1, 2), host(2, 1), 17)), 2);
    assert_eq!(id(capture.packet(host(1, 1), host(2, 1), 6)), 3);
    assert_eq!(id(capture.packet(v6(1), v6(2), 17)), 4);
    assert_eq!(id(capture.packet(mapped(1), mapped(2), 17)), 5);
    assert_eq!(id(capture.packet(v6(2), v6(1), 17)), 4);
}

#[test]
fn an_endpoint_can_talk_to_itself() {
    let mut capture = Capture::new(10);
    capture.packet(host(1, 7), host(1, 7), 17);
    capture.packet(host(1, 7), host(1, 7), 17);
    assert_eq!(capture.get(0).a_to_b.packets, 2);
}

#[test]
fn time_can_go_backwards() {
    let mut table = ConversationTable::default();
    for secs in [5, 2, 9] {
        table.observe(&PacketInfo {
            number: 1,
            timestamp: at(secs),
            source: host(1, 1),
            destination: host(2, 2),
            transport: Transport::UDP,
            traffic: Traffic::packet(0),
            tcp: None,
        });
    }
    let seen = &table.conversations()[0];
    assert_eq!((seen.first_seen, seen.last_seen), (at(2), at(9)));
}

#[test]
fn handshake_and_orderly_close() {
    let mut capture = Capture::new(10);
    capture.tcp(true, SYN, u32::MAX, 0);
    capture.tcp(false, SYN | ACK, 500, 0);
    assert!(!capture.get(0).tcp.unwrap().handshake_seen());
    capture.tcp(true, ACK, 0, 501);
    let state = capture.get(0).tcp.unwrap();
    assert!(state.handshake_seen());
    assert_eq!(state.initial_sequence(Direction::AToB), Some(u32::MAX));
    assert_eq!(state.initial_sequence(Direction::BToA), Some(500));
    assert_eq!(state.close(), TcpClose::Open);
    capture.tcp(false, FIN | ACK, 501, 0);
    capture.tcp(false, FIN | ACK, 501, 0);
    assert_eq!(capture.close(0), TcpClose::HalfClosed(Direction::BToA));
    capture.tcp(true, FIN | ACK, 0, 502);
    assert_eq!(capture.close(0), TcpClose::Fin);
    // Often sent by a browser once everything is over: the close was still orderly.
    capture.tcp(true, RST, 1, 0);
    assert_eq!(capture.close(0), TcpClose::Fin);
    assert_eq!(capture.table.conversations().len(), 1);
}

#[test]
fn initiator_comes_from_the_syn() {
    // The capture starts with the answer.
    let mut capture = Capture::new(10);
    capture.tcp(false, SYN | ACK, 500, 100);
    assert_eq!(capture.get(0).initiator, Direction::BToA);
    assert_eq!(capture.get(0).sender(capture.get(0).initiator), host(1, 5000));
    capture.tcp(true, SYN, 99, 0);
    assert_eq!(capture.get(0).initiator, Direction::BToA);
    assert!(capture.get(0).initiator_known);
    // Without any SYN, the ports decide.
    let mut capture = Capture::new(10);
    capture.tcp(false, ACK, 500, 100);
    assert_eq!(capture.get(0).initiator, Direction::BToA);
    assert!(!capture.get(0).initiator_known);
    assert!(!capture.get(0).tcp.unwrap().handshake_seen());
}

#[test]
fn reused_ports_start_a_new_conversation() {
    let mut capture = Capture::new(10);
    capture.handshake(100, 500);
    capture.tcp(true, FIN | ACK, 101, 501);
    capture.tcp(false, FIN | ACK, 501, 102);
    // A late copy of the old SYN is not a new connection.
    assert_eq!(capture.tcp(true, SYN, 100, 0), 0);
    assert_eq!(capture.tcp(true, SYN, 9000, 0), 1);
    assert_eq!(capture.tcp(false, SYN | ACK, 7000, 9001), 1);
    assert_eq!(capture.tcp(true, ACK, 9001, 7001), 1);
    assert!(capture.get(1).tcp.unwrap().handshake_seen());
    // Opened again by the other side, with its answer captured first.
    capture.tcp(false, RST, 7001, 0);
    assert_eq!(capture.close(1), TcpClose::Reset(Direction::BToA));
    assert_eq!(capture.tcp(true, SYN | ACK, 20_000, 30_001), 2);
    assert_eq!(capture.tcp(false, SYN, 30_000, 0), 2);
    assert_eq!(capture.get(2).initiator, Direction::BToA);
}

#[test]
fn refused_syn_sent_again_stays_in_its_conversation() {
    let mut capture = Capture::new(10);
    capture.tcp(true, SYN, 100, 0);
    capture.tcp(false, RST | ACK, 0, 101);
    assert_eq!(capture.tcp(true, SYN, 100, 0), 0);
    assert_eq!(capture.tcp(false, SYN | ACK, 500, 101), 0);
    // A new attempt has a new number.
    capture.tcp(false, RST | ACK, 0, 101);
    assert_eq!(capture.tcp(true, SYN, 200, 0), 1);
}

#[test]
fn syn_with_another_number_while_open_is_a_conflict() {
    let mut capture = Capture::new(10);
    capture.tcp(true, SYN, 50, 0);
    // Not answered yet: a second attempt.
    capture.handshake(100, 500);
    assert_eq!(capture.get(0).tcp.unwrap().conflicting_syn(), 0);
    assert_eq!(capture.tcp(true, SYN, 9000, 0), 0);
    let state = capture.get(0).tcp.unwrap();
    assert_eq!(state.conflicting_syn(), 1);
    assert_eq!(state.initial_sequence(Direction::AToB), Some(100));
}

#[test]
fn full_table_refuses_new_conversations_only() {
    let mut capture = Capture::new(2);
    capture.handshake(100, 500);
    capture.packet(host(3, 1), host(4, 1), 17);
    assert_eq!(capture.packet(host(5, 1), host(6, 1), 17), Observation::LimitReached);
    assert_eq!(capture.packet(host(6, 1), host(5, 1), 17), Observation::LimitReached);
    assert_eq!(id(capture.packet(host(4, 1), host(3, 1), 17)), 1);
    assert_eq!(capture.table.untracked(), Traffic { packets: 2, bytes: 200 });

    // A refused connection must not be mixed with the one it replaces.
    capture.tcp(true, RST, 101, 0);
    let header = |flags, seq| Some(TcpHeader { seq, ack: 0, flags });
    let (client, server) = (host(1, 5000), host(2, 80));
    for (flags, seq) in [(SYN, 9000), (ACK, 9001)] {
        let seen = capture.observe(client, server, Transport::TCP, header(flags, seq));
        assert_eq!(seen, Observation::LimitReached);
    }
    assert_eq!(capture.get(0).a_to_b.packets, 3);
    assert_eq!(capture.table.conversations().len(), 2);
}

#[test]
fn table_without_room() {
    let mut capture = Capture::new(0);
    assert_eq!(capture.packet(host(1, 1), host(2, 1), 17), Observation::LimitReached);
}

#[test]
fn initiator_is_guessed_from_the_ports() {
    use Direction::{AToB, BToA};
    let cases = [
        (443, 50_000, BToA),
        (50_000, 443, AToB),
        (443, 8080, BToA),
        (8080, 50_000, BToA),
        (50_000, 8080, AToB),
        // DHCP, mDNS, two dynamic ports: nothing to choose from, so the first sender.
        (68, 67, AToB),
        (67, 68, AToB),
        (5353, 5353, AToB),
        (60_000, 50_000, AToB),
        (1023, 1024, BToA),
        (49_151, 49_152, BToA),
    ];
    for (source, destination, expected) in cases {
        for transport in [6, 17] {
            let mut capture = Capture::new(1);
            capture.packet(host(1, source), host(2, destination), transport);
            let seen = capture.get(0);
            assert_eq!((seen.initiator, seen.initiator_known), (expected, false), "{source}");
        }
    }
    // A SYN overrides the guess.
    let mut capture = Capture::new(1);
    let header = Some(TcpHeader { seq: 1, ack: 0, flags: SYN });
    capture.observe(host(1, 20), host(2, 50_000), Transport::TCP, header);
    assert_eq!((capture.get(0).initiator, capture.get(0).initiator_known), (AToB, true));
}

#[test]
fn answered_syn_opens_a_new_conversation() {
    let mut capture = Capture::new(10);
    capture.handshake(1000, 2000);
    // The end was not captured. The SYN is sent twice, then answered.
    assert_eq!(capture.tcp(true, SYN, 3_000_000_000, 0), 0);
    assert_eq!(capture.tcp(true, SYN, 3_000_000_000, 0), 0);
    assert_eq!(capture.get(0).tcp.unwrap().conflicting_syn(), 2);
    assert_eq!(capture.tcp(false, SYN | ACK, 2_500_000_000, 3_000_000_001), 1);
    assert_eq!(capture.tcp(true, ACK, 3_000_000_001, 2_500_000_001), 1);
    assert_eq!(capture.get(0).tcp.unwrap().conflicting_syn(), 0);
    let seen = capture.get(1);
    assert!(seen.tcp.unwrap().handshake_seen());
    assert_eq!(seen.sender(seen.initiator), host(1, 5000));
    assert!(seen.initiator_known);
}

#[test]
fn reuse_after_a_capture_from_the_middle() {
    let mut capture = Capture::new(10);
    capture.tcp(true, ACK, 1000, 2000);
    capture.tcp(false, ACK, 2000, 1000);
    assert_eq!(capture.tcp(true, SYN, 700_000, 0), 0);
    assert!(!capture.get(0).initiator_known);
    // Refused: the reset must not close the previous connection.
    assert_eq!(capture.tcp(false, RST | ACK, 0, 700_001), 1);
    assert_eq!(capture.close(0), TcpClose::Open);
    assert_eq!(capture.close(1), TcpClose::Reset(Direction::AToB));
    // A SYN captured after the first data is not a conflict.
    let mut capture = Capture::new(10);
    capture.tcp(true, ACK, 1000, 2000);
    capture.tcp(true, SYN, 999, 0);
    capture.tcp(false, SYN | ACK, 1999, 1000);
    assert_eq!(capture.table.conversations().len(), 1);
    assert_eq!(capture.get(0).tcp.unwrap().conflicting_syn(), 0);
}

#[test]
fn forged_syn_does_not_divert_a_conversation() {
    let mut capture = Capture::new(10);
    capture.handshake(1000, 2000);
    capture.tcp(true, SYN, 3_000_000_000, 0);
    // RFC 5961: the receiver answers with the numbers of the real connection.
    assert_eq!(capture.tcp(false, ACK, 2001, 1001), 0);
    assert_eq!(capture.tcp(true, ACK, 1001, 2001), 0);
    assert_eq!(capture.get(0).tcp.unwrap().conflicting_syn(), 1);
}

#[test]
fn accepted_after_a_refusal_is_open() {
    let mut capture = Capture::new(10);
    capture.tcp(true, SYN, 1000, 0);
    capture.tcp(false, RST | ACK, 0, 1001);
    capture.tcp(true, SYN, 1000, 0);
    assert_eq!(capture.close(0), TcpClose::Reset(Direction::BToA));
    capture.tcp(false, SYN | ACK, 2000, 1001);
    assert_eq!(capture.close(0), TcpClose::Open);
    capture.tcp(true, ACK, 1001, 2001);
    assert!(capture.get(0).tcp.unwrap().handshake_seen());
    // A SYN-ACK sent again after a reset opens nothing, unless the SYN came again too.
    capture.tcp(true, RST, 1001, 0);
    capture.tcp(false, SYN | ACK, 2000, 1001);
    assert_eq!(capture.close(0), TcpClose::Reset(Direction::AToB));
    capture.tcp(true, SYN, 1000, 0);
    capture.tcp(false, SYN | ACK, 2000, 1001);
    assert_eq!(capture.close(0), TcpClose::Open);
    assert_eq!(capture.table.conversations().len(), 1);
}
