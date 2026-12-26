//! What is remembered of each packet: a few bytes, whatever its size.

use crate::{
    dto::{ProtocolCount, Way},
    present,
};
use octetry_analysis::{Flows, Input};
use octetry_capfile::{CaptureIndex, PacketLocation, TimestampPrecision};
use octetry_core::{Address, CapturedPacket, Detail, Dissection, Engine, PacketStatus, Timestamp};
use octetry_reassembly::{ConversationTable, Observation};
use std::net::IpAddr;

/// Whether a packet leaves or reaches this computer.
fn way(addresses: Option<(Address, Address)>, local: &[IpAddr]) -> Option<Way> {
    let (source, destination) = addresses?;
    let ours = |address: Address| match address {
        Address::Ipv4(ip) => local.contains(&ip.into()),
        Address::Ipv6(ip) => local.contains(&ip.into()),
        Address::Mac(_) => false,
    };
    if ours(source) { Some(Way::Out) } else { ours(destination).then_some(Way::In) }
}

pub(super) const NO_CONVERSATION: u32 = u32::MAX;

/// What the packet list needs to narrow itself without reading the file again.
#[derive(Clone, Copy)]
pub(super) struct Mark {
    pub(super) conversation: u32,
    pub(super) protocol: u16,
    pub(super) problem: bool,
    /// Known only for a live capture.
    pub(super) way: Option<Way>,
}

#[derive(Default)]
pub(super) struct Data {
    pub(super) index: CaptureIndex,
    pub(super) marks: Vec<Mark>,
    pub(super) conversations: ConversationTable,
    pub(super) protocols: Vec<ProtocolCount>,
    pub(super) precision: Option<TimestampPrecision>,
    pub(super) first: Option<Timestamp>,
    pub(super) earliest: Option<Timestamp>,
    pub(super) latest: Option<Timestamp>,
    pub(super) problems: u64,
    pub(super) truncated: u64,
    pub(super) bytes: u64,
    pub(super) read_bytes: u64,
    pub(super) error: Option<String>,
    pub(super) finished: bool,
}

/// What is remembered of a packet once its bytes are gone.
pub(super) struct Analysed {
    metadata: octetry_core::PacketMetadata,
    protocol: &'static str,
    problem: bool,
    truncated: bool,
    way: Option<Way>,
    flow: Option<octetry_reassembly::PacketInfo>,
    /// Packets that carried this unit, if it was cut into IP fragments.
    fragments: Vec<u64>,
}

impl Analysed {
    pub(super) fn new(
        engine: &Engine,
        packet: CapturedPacket<'_>,
        dissection: &mut Dissection,
        flows: &mut Flows,
        local: &[IpAddr],
    ) -> Self {
        let view = engine.dissect(packet, Detail::Fields, dissection);
        let mut flow = None;
        let mut fragments = Vec::new();
        flows.push(packet, view, |unit, sources| {
            if let Input::Tcp(info, _) | Input::Datagram(info, _) | Input::Other(info) = unit {
                flow = Some(info);
                fragments = sources.iter().map(|source| source.packet).collect();
            }
        });
        Self {
            metadata: packet.metadata,
            protocol: present::protocol(view),
            problem: present::is_problem(view),
            truncated: view.dissection().status() == PacketStatus::Truncated,
            way: way(view.dissection().endpoints().addresses, local),
            flow,
            fragments,
        }
    }
}

impl Data {
    pub(super) fn add(&mut self, packet: Analysed, location: PacketLocation) {
        let time = packet.metadata.timestamp;
        self.first.get_or_insert(time);
        self.earliest = Some(self.earliest.map_or(time, |known| known.min(time)));
        self.latest = Some(self.latest.map_or(time, |known| known.max(time)));
        self.problems += u64::from(packet.problem);
        self.truncated += u64::from(packet.truncated);
        self.bytes += u64::from(packet.metadata.original_len);
        let name = packet.protocol;
        let known = self.protocols.iter().position(|p| p.name == name);
        let protocol = known.unwrap_or_else(|| {
            self.protocols.push(ProtocolCount { name, count: 0 });
            self.protocols.len() - 1
        });
        if let Some(entry) = self.protocols.get_mut(protocol) {
            entry.count += 1;
        }
        let conversation = match packet.flow.map(|info| self.conversations.observe(&info)) {
            Some(Observation::Tracked { id, .. }) => id.0,
            _ => NO_CONVERSATION,
        };
        for number in packet.fragments {
            let position = number.checked_sub(1).and_then(|n| usize::try_from(n).ok());
            if let Some(mark) = position.and_then(|position| self.marks.get_mut(position)) {
                mark.conversation = conversation;
            }
        }
        self.marks.push(Mark {
            conversation,
            protocol: u16::try_from(protocol).unwrap_or(u16::MAX),
            problem: packet.problem,
            way: packet.way,
        });
        self.index.push(packet.metadata, location);
    }
}
