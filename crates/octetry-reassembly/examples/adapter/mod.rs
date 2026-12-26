//! Fills the inputs of this crate from a dissection. Copy it to use the crate with
//! `octetry-protocols`; it lives here because the library knows no protocol field.

use octetry_core::{
    Address, CapturedPacket, Dissection, DissectionView, Engine, FieldSpec, FieldValue, LayerView,
    LinkType, PacketMetadata, RegistryBuilder, RegistryError, ResourceLimits, Route,
};
use octetry_protocols::{ipv4, tcp, udp};
use octetry_reassembly::{
    Datagram, Endpoint, IpFragment, PacketInfo, TcpFlags, TcpHeader, TcpSegment, Traffic, Transport,
};

/// What a packet contains for reassembly.
#[derive(Debug, Clone, Copy)]
pub enum Input<'a> {
    /// IP fragment, for the `Defragmenter`. Its transport header must not be used.
    Fragment(IpFragment<'a>),
    /// Whole TCP segment, for the `ConversationTable` then the `TcpReassembler`.
    Tcp(PacketInfo, TcpSegment<'a>),
    /// Any other packet of a conversation, for the `ConversationTable`.
    Other(PacketInfo),
}

/// Needs a dissection at `Detail::Fields`. `None` if there is neither fragment nor transport.
pub fn input<'a>(packet: CapturedPacket<'a>, view: DissectionView<'_>) -> Option<Input<'a>> {
    let ip = view.layers().rev().find(|layer| is(*layer, &ipv4::IPV4.root));
    if let Some(fragment) = ip.and_then(|ip| fragment(packet, ip)) {
        return Some(Input::Fragment(fragment));
    }
    transport(packet, view, view.dissection().endpoints().addresses?)
}

/// Engine for the payload of reassembled datagrams, whose link type is the IP protocol.
pub fn datagram_engine() -> Result<Engine, RegistryError> {
    let mut builder = RegistryBuilder::default();
    builder
        .register(&tcp::Tcp, &[Route::LinkType(6)])?
        .register(&udp::Udp, &[Route::LinkType(17)])?;
    Ok(Engine::new(builder.build(), ResourceLimits::default()))
}

/// Reads a reassembled datagram. `last` is the packet that completed it: it stands for it.
pub fn datagram_input<'a>(
    engine: &Engine,
    datagram: &'a Datagram,
    last: PacketMetadata,
) -> Option<Input<'a>> {
    let metadata = PacketMetadata {
        original_len: u32::try_from(datagram.payload.len()).ok()?,
        link_type: LinkType(datagram.protocol.into()),
        ..last
    };
    let packet = CapturedPacket { metadata, data: &datagram.payload };
    let mut out = Dissection::default();
    let view = engine.dissect(packet, octetry_core::Detail::Fields, &mut out);
    transport(packet, view, (datagram.source, datagram.destination))
}

fn is(layer: LayerView<'_>, root: &'static FieldSpec) -> bool {
    std::ptr::eq(&layer.protocol().spec().root, root)
}

fn number(layer: LayerView<'_>, field: &'static FieldSpec) -> Option<u32> {
    match layer.get(field)? {
        FieldValue::Unsigned(value) => u32::try_from(value).ok(),
        _ => None,
    }
}

/// Captured bytes of a payload of `wire_len` bytes, which excludes the link padding.
fn payload<'a>(packet: CapturedPacket<'a>, start: u32, wire_len: u32) -> &'a [u8] {
    let start = usize::try_from(start).unwrap_or(usize::MAX);
    let rest = packet.data.get(start..).unwrap_or_default();
    let len = usize::try_from(wire_len).unwrap_or(usize::MAX);
    rest.get(..len).unwrap_or(rest)
}

fn fragment<'a>(packet: CapturedPacket<'a>, ip: LayerView<'_>) -> Option<IpFragment<'a>> {
    let offset = number(ip, &ipv4::FRAGMENT_OFFSET)?;
    let more = ip.get(&ipv4::FLAG_MF)? == FieldValue::Bool(true);
    if offset == 0 && !more {
        return None;
    }
    let (Some(FieldValue::Ipv4(source)), Some(FieldValue::Ipv4(destination))) =
        (ip.get(&ipv4::SOURCE), ip.get(&ipv4::DESTINATION))
    else {
        return None;
    };
    let total = number(ip, &ipv4::TOTAL_LENGTH)?;
    let wire_len = total.checked_sub(number(ip, &ipv4::HEADER_LENGTH)?)?;
    Some(IpFragment {
        number: packet.metadata.number,
        timestamp: packet.metadata.timestamp,
        source: Address::Ipv4(source),
        destination: Address::Ipv4(destination),
        id: number(ip, &ipv4::IDENTIFICATION)?,
        protocol: u8::try_from(number(ip, &ipv4::PROTOCOL)?).ok()?,
        offset,
        more,
        payload: payload(packet, ip.range().end(), wire_len),
        wire_len,
        packet_len: packet.metadata.original_len,
    })
}

fn transport<'a>(
    packet: CapturedPacket<'a>,
    view: DissectionView<'_>,
    (source, destination): (Address, Address),
) -> Option<Input<'a>> {
    let PacketMetadata { number: rank, timestamp, original_len, .. } = packet.metadata;
    let (source_port, destination_port) = view.dissection().endpoints().ports?;
    let layer = view.layers().rev().find(|l| is(*l, &tcp::TCP.root) || is(*l, &udp::UDP.root))?;
    let is_tcp = is(layer, &tcp::TCP.root);
    let header = || {
        Some(TcpHeader {
            seq: number(layer, &tcp::SEQUENCE)?,
            ack: number(layer, &tcp::ACKNOWLEDGMENT)?,
            flags: TcpFlags(u16::try_from(number(layer, &tcp::FLAGS)?).ok()?),
        })
    };
    let header = if is_tcp { header() } else { None };
    let info = PacketInfo {
        number: rank,
        timestamp,
        source: Endpoint { address: source, port: source_port },
        destination: Endpoint { address: destination, port: destination_port },
        transport: if is_tcp { Transport::TCP } else { Transport::UDP },
        traffic: Traffic::packet(original_len),
        tcp: header,
    };
    // Emitted last by the dissector: absent if the header is damaged or cut.
    let wire_len = number(layer, &tcp::PAYLOAD_LENGTH);
    let (Some(header), Some(wire_len)) = (header, wire_len) else {
        return Some(Input::Other(info));
    };
    let payload = payload(packet, layer.range().end(), wire_len);
    Some(Input::Tcp(info, TcpSegment { number: rank, timestamp, header, payload, wire_len }))
}
