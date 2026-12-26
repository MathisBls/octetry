use octetry_core::{Address, Timestamp};
use std::{collections::HashMap, ops::BitOr};

/// Address and port of one side. Protocols without ports use port 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Endpoint {
    /// Address.
    pub address: Address,
    /// Port.
    pub port: u16,
}

/// Transport protocol, as an IP protocol number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Transport(pub u8);

impl Transport {
    /// TCP.
    pub const TCP: Self = Self(6);
    /// UDP.
    pub const UDP: Self = Self(17);
}

/// TCP flags, with the bit values of the TCP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags(pub u16);

impl TcpFlags {
    /// No more data from the sender.
    pub const FIN: Self = Self(0x01);
    /// Synchronize sequence numbers.
    pub const SYN: Self = Self(0x02);
    /// Reset the connection.
    pub const RST: Self = Self(0x04);
    /// The acknowledgment number is significant.
    pub const ACK: Self = Self(0x10);

    /// True if every flag of `other` is set.
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for TcpFlags {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Parts of the TCP header that connection tracking needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpHeader {
    /// Sequence number, as transmitted.
    pub seq: u32,
    /// Acknowledgment number; ignored unless the ACK flag is set.
    pub ack: u32,
    /// Flags.
    pub flags: TcpFlags,
}

/// One packet, as the conversation table sees it.
#[derive(Debug, Clone, Copy)]
pub struct PacketInfo {
    /// Position in the capture.
    pub number: u64,
    /// Capture time.
    pub timestamp: Timestamp,
    /// Sender.
    pub source: Endpoint,
    /// Receiver.
    pub destination: Endpoint,
    /// Transport protocol.
    pub transport: Transport,
    /// What to count: one packet and its length on the wire, or the total of the fragments.
    pub traffic: Traffic,
    /// TCP header; `None` for another protocol or if it could not be read.
    pub tcp: Option<TcpHeader>,
}

/// Way of a packet within its conversation. `A` is the source of the first packet seen: this
/// never changes, whereas the initiator may only be known later.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Direction {
    /// From [`Conversation::a`] to [`Conversation::b`].
    AToB,
    /// From [`Conversation::b`] to [`Conversation::a`].
    BToA,
}

impl Direction {
    /// The other way.
    #[must_use]
    pub const fn reverse(self) -> Self {
        match self {
            Self::AToB => Self::BToA,
            Self::BToA => Self::AToB,
        }
    }
}

/// Identifier of a conversation: its rank of appearance, from 0. Never reused by a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ConversationId(pub u32);

/// Packets and bytes counted together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Traffic {
    /// Packets.
    pub packets: u64,
    /// Bytes.
    pub bytes: u64,
}

impl Traffic {
    /// One packet of `bytes` bytes.
    #[must_use]
    pub fn packet(bytes: u32) -> Self {
        Self { packets: 1, bytes: bytes.into() }
    }

    fn count(&mut self, other: Self) {
        self.packets = self.packets.saturating_add(other.packets);
        self.bytes = self.bytes.saturating_add(other.bytes);
    }
}

/// How far a TCP connection is from its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpClose {
    /// Neither FIN nor RST seen.
    #[default]
    Open,
    /// One side sent FIN.
    HalfClosed(Direction),
    /// Both sides sent FIN.
    Fin,
    /// RST sent this way before both FIN were seen.
    Reset(Direction),
}

impl TcpClose {
    /// True after FIN from both sides, or RST.
    pub const fn is_closed(self) -> bool {
        matches!(self, Self::Fin | Self::Reset(_))
    }
}

/// One side of a TCP connection.
#[derive(Debug, Clone, Copy, Default)]
struct TcpSide {
    isn: Option<u32>,
    syn_acked: bool,
    /// Sequence number of the first segment seen that is neither SYN nor RST.
    first_seq: Option<u32>,
}

/// SYN that contradicts its conversation. It opens another one if the other side answers it.
#[derive(Debug, Clone, Copy)]
struct RivalSyn {
    direction: Direction,
    seq: u32,
    /// It was a SYN-ACK.
    answers: bool,
    copies: u32,
}

/// Summary of a TCP connection, from the headers alone. Sequence numbers of RST and FIN are not
/// validated: a forged one is taken at face value.
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpState {
    a: TcpSide,
    b: TcpSide,
    close: TcpClose,
    /// The initiator tried again after the reset.
    retried: bool,
    conflicting_syn: u32,
    rival: Option<RivalSyn>,
}

impl TcpState {
    /// Initial sequence number sent this way, if its SYN was seen.
    pub fn initial_sequence(&self, direction: Direction) -> Option<u32> {
        self.side(direction).isn
    }
    /// True once the SYN of both sides was seen and acknowledged.
    pub fn handshake_seen(&self) -> bool {
        self.a.syn_acked && self.b.syn_acked
    }
    /// How the connection ended, if it did.
    pub fn close(&self) -> TcpClose {
        self.close
    }
    /// SYNs that contradict this connection while it was open, and that no answer turned into a
    /// conversation of their own. Above zero, either they were forged, or a later connection on
    /// the same ports is mixed with this one and its data is ignored by the reassembler.
    pub fn conflicting_syn(&self) -> u32 {
        self.conflicting_syn
    }
    fn side(&self, direction: Direction) -> &TcpSide {
        match direction {
            Direction::AToB => &self.a,
            Direction::BToA => &self.b,
        }
    }
    fn side_mut(&mut self, direction: Direction) -> &mut TcpSide {
        match direction {
            Direction::AToB => &mut self.a,
            Direction::BToA => &mut self.b,
        }
    }
    /// True if this SYN can only belong to a later connection between the same endpoints.
    fn is_reopened_by(&self, header: TcpHeader, direction: Direction) -> bool {
        let answers = header.flags.contains(TcpFlags::ACK)
            && self.side(direction.reverse()).isn.is_some_and(|isn| acknowledges(header.ack, isn));
        header.flags.contains(TcpFlags::SYN)
            && self.close.is_closed()
            && self.side(direction).isn != Some(header.seq)
            && !(self.side(direction).isn.is_none() && answers)
    }
    /// The contradicting SYN that this packet answers, if any.
    fn answered_rival(&self, header: TcpHeader, direction: Direction) -> Option<RivalSyn> {
        let TcpHeader { ack, flags, .. } = header;
        self.rival.filter(|rival| {
            rival.direction != direction
                && flags.contains(TcpFlags::ACK)
                && if flags.contains(TcpFlags::SYN) {
                    is_just_after(ack, rival.seq)
                } else {
                    ack == rival.seq.wrapping_add(1)
                }
        })
    }
    /// Another conversation took this SYN.
    fn forget_rival(&mut self) {
        if let Some(rival) = self.rival.take() {
            self.conflicting_syn = self.conflicting_syn.saturating_sub(rival.copies);
        }
    }
    /// Records a SYN. False if it contradicts what this side already sent.
    fn accept_syn(&mut self, seq: u32, answers: bool, direction: Direction) -> bool {
        let side = self.side_mut(direction);
        let compatible = match (side.isn, side.first_seq) {
            (Some(isn), _) if isn == seq => true,
            // The first attempt was never answered: this one replaces it.
            (Some(_), None) => !side.syn_acked,
            (Some(_), Some(_)) => false,
            // The capture may have put the SYN after the first data.
            (None, first) => first.is_none_or(|first| is_just_after(first, seq)),
        };
        if compatible {
            side.isn = Some(seq);
            return true;
        }
        self.conflicting_syn = self.conflicting_syn.saturating_add(1);
        let copies = match self.rival {
            Some(rival) if (rival.direction, rival.seq) == (direction, seq) => rival.copies,
            _ => 0,
        };
        self.rival = Some(RivalSyn { direction, seq, answers, copies: copies.saturating_add(1) });
        false
    }
    /// Returns false for a SYN that contradicts the connection, which is then unchanged.
    fn update(&mut self, header: TcpHeader, direction: Direction) -> bool {
        let TcpHeader { seq, ack, flags } = header;
        let answers = flags.contains(TcpFlags::ACK);
        if flags.contains(TcpFlags::SYN) {
            let first_syn = self.side(direction).isn.is_none();
            if !self.accept_syn(seq, answers, direction) {
                return false;
            }
            if matches!(self.close, TcpClose::Reset(_)) {
                let peer = self.side(direction.reverse()).isn;
                if !answers {
                    self.retried = true;
                } else if (first_syn || self.retried)
                    && peer.is_some_and(|isn| is_just_after(ack, isn))
                {
                    // The same SYN was refused, then accepted.
                    self.close = TcpClose::Open;
                }
            }
        } else if !flags.contains(TcpFlags::RST) {
            self.side_mut(direction).first_seq.get_or_insert(seq);
        }
        if flags.contains(TcpFlags::ACK) {
            let peer = self.side_mut(direction.reverse());
            if peer.isn.is_some_and(|isn| acknowledges(ack, isn)) {
                peer.syn_acked = true;
            }
        }
        if flags.contains(TcpFlags::RST) && !self.close.is_closed() {
            self.retried = false;
            self.close = TcpClose::Reset(direction);
        } else if flags.contains(TcpFlags::FIN) {
            self.close = match self.close {
                TcpClose::Open => TcpClose::HalfClosed(direction),
                TcpClose::HalfClosed(first) if first != direction => TcpClose::Fin,
                other => other,
            };
        }
        true
    }
}

/// True if `number` is the first one after the SYN numbered `isn`, or close behind: the SYN can
/// carry data (RFC 7413), and packets can be captured out of order.
fn is_just_after(number: u32, isn: u32) -> bool {
    number.wrapping_sub(isn.wrapping_add(1)) <= 1 << 16
}

/// Side that looks like the client when no SYN tells: the other one has a service port. System
/// ports are below 1024, and clients usually take theirs from 49152 up (RFC 6335, section 6).
fn guess_initiator(packet: &PacketInfo) -> Direction {
    let (source, destination) = (packet.source.port, packet.destination.port);
    for limit in [1024, 49_152] {
        match (source < limit, destination < limit) {
            (true, false) => return Direction::BToA,
            (false, true) => return Direction::AToB,
            _ => {}
        }
    }
    Direction::AToB
}

/// True if `ack` covers the SYN numbered `isn` (RFC 9293, section 3.4: arithmetic modulo 2^32).
fn acknowledges(ack: u32, isn: u32) -> bool {
    ack.wrapping_sub(isn).cast_signed() > 0
}

/// Packets exchanged between two endpoints over one transport.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Conversation {
    /// Identifier.
    pub id: ConversationId,
    /// Source of the first packet seen.
    pub a: Endpoint,
    /// Destination of the first packet seen.
    pub b: Endpoint,
    /// Transport protocol.
    pub transport: Transport,
    /// Number of the first packet.
    pub first_packet: u64,
    /// Earliest timestamp.
    pub first_seen: Timestamp,
    /// Latest timestamp.
    pub last_seen: Timestamp,
    /// Way of the packets sent by the initiator, or client. Certain only if `initiator_known`.
    /// Otherwise it is guessed: the server is the only side with a port below 1024, else the
    /// only side with a port below 49152, else the receiver of the first packet.
    pub initiator: Direction,
    /// True if a SYN told who the initiator is. Always false for another transport than TCP.
    pub initiator_known: bool,
    /// Packets from `a` to `b`.
    pub a_to_b: Traffic,
    /// Packets from `b` to `a`.
    pub b_to_a: Traffic,
    /// TCP state; `None` for another transport.
    pub tcp: Option<TcpState>,
}

impl Conversation {
    fn new(id: ConversationId, packet: &PacketInfo) -> Self {
        Self {
            id,
            a: packet.source,
            b: packet.destination,
            transport: packet.transport,
            first_packet: packet.number,
            first_seen: packet.timestamp,
            last_seen: packet.timestamp,
            initiator: guess_initiator(packet),
            initiator_known: false,
            a_to_b: Traffic::default(),
            b_to_a: Traffic::default(),
            tcp: (packet.transport == Transport::TCP).then(TcpState::default),
        }
    }
    /// Conversation opened by the answer to a SYN that was counted in the previous one.
    fn adopt(&mut self, rival: RivalSyn) {
        if let Some(state) = &mut self.tcp {
            state.b.isn = Some(rival.seq);
        }
        self.initiator = if rival.answers { Direction::AToB } else { Direction::BToA };
        self.initiator_known = true;
    }
    /// Traffic sent one way.
    pub fn traffic(&self, direction: Direction) -> Traffic {
        match direction {
            Direction::AToB => self.a_to_b,
            Direction::BToA => self.b_to_a,
        }
    }
    /// Side that sends in this direction.
    pub fn sender(&self, direction: Direction) -> Endpoint {
        match direction {
            Direction::AToB => self.a,
            Direction::BToA => self.b,
        }
    }
    /// An endpoint talking to itself only has `AToB`: nothing tells the two sides apart.
    fn direction_of(&self, packet: &PacketInfo) -> Direction {
        if packet.source == self.a { Direction::AToB } else { Direction::BToA }
    }
    fn update(&mut self, packet: &PacketInfo, direction: Direction) {
        self.first_seen = self.first_seen.min(packet.timestamp);
        self.last_seen = self.last_seen.max(packet.timestamp);
        match direction {
            Direction::AToB => self.a_to_b.count(packet.traffic),
            Direction::BToA => self.b_to_a.count(packet.traffic),
        }
        let (Some(state), Some(header)) = (&mut self.tcp, packet.tcp) else { return };
        let accepted = state.update(header, direction);
        if accepted && !self.initiator_known && header.flags.contains(TcpFlags::SYN) {
            self.initiator_known = true;
            let answers = header.flags.contains(TcpFlags::ACK);
            self.initiator = if answers { direction.reverse() } else { direction };
        }
    }
}

/// Bounds of a [`ConversationTable`].
#[derive(Debug, Clone, Copy)]
pub struct ConversationLimits {
    /// Conversations kept. Beyond it, new ones are refused and the existing ones go on.
    pub max_conversations: u32,
}

impl Default for ConversationLimits {
    fn default() -> Self {
        Self { max_conversations: 1 << 18 }
    }
}

/// What the table did with a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observation {
    /// The packet was counted.
    Tracked {
        /// Conversation.
        id: ConversationId,
        /// Way of the packet.
        direction: Direction,
        /// True if this packet started the conversation.
        started: bool,
    },
    /// The packet belongs to a conversation refused because the table is full. It is counted in
    /// [`ConversationTable::untracked`].
    LimitReached,
}

/// Address and port in a form that can be ordered.
type RawEndpoint = (u8, [u8; 16], u16);

/// Unordered pair of endpoints: the lower one comes first.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Key(RawEndpoint, RawEndpoint, Transport);

impl Key {
    fn new(packet: &PacketInfo) -> Self {
        let (x, y) = (raw(packet.source), raw(packet.destination));
        if x <= y { Self(x, y, packet.transport) } else { Self(y, x, packet.transport) }
    }
}

fn raw(endpoint: Endpoint) -> RawEndpoint {
    let mut bytes = [0; 16];
    let (family, address): (u8, &[u8]) = match &endpoint.address {
        Address::Mac(mac) => (0, mac),
        Address::Ipv4(ip) => (4, &ip.octets()),
        Address::Ipv6(ip) => (6, &ip.octets()),
    };
    for (to, from) in bytes.iter_mut().zip(address) {
        *to = *from;
    }
    (family, bytes, endpoint.port)
}

/// Conversations of a capture, in order of appearance. Nothing is ever evicted, so an
/// identifier stays valid as long as the table.
#[derive(Default)]
pub struct ConversationTable {
    limits: ConversationLimits,
    conversations: Vec<Conversation>,
    /// Current conversation of each pair of endpoints.
    current: HashMap<Key, ConversationId>,
    untracked: Traffic,
}

impl ConversationTable {
    /// Creates an empty table.
    pub fn new(limits: ConversationLimits) -> Self {
        Self { limits, ..Self::default() }
    }
    /// Counts one packet.
    pub fn observe(&mut self, packet: &PacketInfo) -> Observation {
        let key = Key::new(packet);
        let mut previous = None;
        if let Some(&id) = self.current.get(&key)
            && let Some(conversation) = self.conversations.get_mut(index(id))
        {
            let direction = conversation.direction_of(packet);
            let mut reopened = false;
            if let (Some(state), Some(header)) = (&conversation.tcp, packet.tcp) {
                previous = state.answered_rival(header, direction).map(|rival| (id, rival));
                reopened = previous.is_some() || state.is_reopened_by(header, direction);
            }
            if !reopened {
                conversation.update(packet, direction);
                return Observation::Tracked { id, direction, started: false };
            }
        }
        let id = u32::try_from(self.conversations.len())
            .ok()
            .filter(|&id| id < self.limits.max_conversations)
            .map(ConversationId);
        let Some(id) = id else {
            // If a new connection was refused, its packets must not go to the previous one.
            self.current.remove(&key);
            self.untracked.count(packet.traffic);
            return Observation::LimitReached;
        };
        let mut conversation = Conversation::new(id, packet);
        if let Some((previous, rival)) = previous {
            conversation.adopt(rival);
            let state = self.conversations.get_mut(index(previous));
            if let Some(state) = state.and_then(|previous| previous.tcp.as_mut()) {
                state.forget_rival();
            }
        }
        conversation.update(packet, Direction::AToB);
        self.conversations.push(conversation);
        self.current.insert(key, id);
        Observation::Tracked { id, direction: Direction::AToB, started: true }
    }
    /// Conversation by identifier.
    pub fn get(&self, id: ConversationId) -> Option<&Conversation> {
        self.conversations.get(index(id))
    }
    /// Every conversation, indexed by identifier.
    pub fn conversations(&self) -> &[Conversation] {
        &self.conversations
    }
    /// Packets refused because the table was full.
    pub fn untracked(&self) -> Traffic {
        self.untracked
    }
}

fn index(id: ConversationId) -> usize {
    usize::try_from(id.0).unwrap_or(usize::MAX)
}
