//! Fills the inputs of `octetry-reassembly` from a dissection.

use octetry_core::{
    Address, CapturedPacket, Dissection, DissectionView, Engine, FieldSpec, FieldValue, LayerView,
    LinkType, PacketMetadata, RegistryBuilder, RegistryError, ResourceLimits, Route,
};
use octetry_protocols::{ipv4, ipv6, ipv6_ext, tcp, udp};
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
    /// UDP datagram and its captured payload.
    Datagram(PacketInfo, &'a [u8]),
    /// TCP segment whose header is damaged or cut, for the `ConversationTable` only.
    Other(PacketInfo),
}

/// Needs a dissection at `Detail::Fields`. `None` if there is neither fragment nor transport.
pub fn input<'a>(packet: CapturedPacket<'a>, view: DissectionView<'_>) -> Option<Input<'a>> {
    if let Some(fragment) = fragment(packet, view) {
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
    let mut whole = transport(packet, view, (datagram.source, datagram.destination))?;
    if let Input::Tcp(info, _) | Input::Datagram(info, _) | Input::Other(info) = &mut whole {
        info.traffic = datagram.traffic;
    }
    Some(whole)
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

fn fragment<'a>(packet: CapturedPacket<'a>, view: DissectionView<'_>) -> Option<IpFragment<'a>> {
    // The innermost header decides: a tunnel can carry a fragment, or be cut into fragments.
    let layer = view
        .layers()
        .rev()
        .find(|layer| is(*layer, &ipv4::IPV4.root) || is(*layer, &ipv6_ext::FRAGMENT.root))?;
    let common = if is(layer, &ipv4::IPV4.root) {
        fragment_v4(packet, layer)
    } else {
        fragment_v6(packet, view, layer)
    }?;
    // A lone fragment is a whole packet (RFC 6946).
    (common.offset != 0 || common.more).then_some(common)
}

fn fragment_v4<'a>(packet: CapturedPacket<'a>, ip: LayerView<'_>) -> Option<IpFragment<'a>> {
    let total = number(ip, &ipv4::TOTAL_LENGTH)?;
    let wire_len = total.checked_sub(number(ip, &ipv4::HEADER_LENGTH)?)?;
    Some(IpFragment {
        number: packet.metadata.number,
        timestamp: packet.metadata.timestamp,
        source: ip_address(ip.get(&ipv4::SOURCE)?)?,
        destination: ip_address(ip.get(&ipv4::DESTINATION)?)?,
        id: number(ip, &ipv4::IDENTIFICATION)?,
        protocol: u8::try_from(number(ip, &ipv4::PROTOCOL)?).ok()?,
        offset: number(ip, &ipv4::FRAGMENT_OFFSET)?,
        more: ip.get(&ipv4::FLAG_MF)? == FieldValue::Bool(true),
        payload: payload(packet, ip.range().end(), wire_len),
        wire_len,
        packet_len: packet.metadata.original_len,
    })
}

fn fragment_v6<'a>(
    packet: CapturedPacket<'a>,
    view: DissectionView<'_>,
    header: LayerView<'_>,
) -> Option<IpFragment<'a>> {
    let start = header.range().end();
    let ip = view
        .layers()
        .rev()
        .find(|layer| is(*layer, &ipv6::IPV6.root) && layer.range().end() <= start)?;
    let end = ip.range().end().checked_add(number(ip, &ipv6::PAYLOAD_LENGTH)?)?;
    let wire_len = end.checked_sub(start)?;
    Some(IpFragment {
        number: packet.metadata.number,
        timestamp: packet.metadata.timestamp,
        source: ip_address(ip.get(&ipv6::SOURCE)?)?,
        destination: ip_address(ip.get(&ipv6::DESTINATION)?)?,
        id: number(header, &ipv6_ext::FRAGMENT_ID)?,
        protocol: u8::try_from(number(header, &ipv6_ext::FRAGMENT_NEXT_HEADER)?).ok()?,
        offset: number(header, &ipv6_ext::FRAGMENT_OFFSET)?,
        more: header.get(&ipv6_ext::FRAGMENT_MORE)? == FieldValue::Bool(true),
        payload: payload(packet, start, wire_len),
        wire_len,
        packet_len: packet.metadata.original_len,
    })
}

fn ip_address(value: FieldValue<'_>) -> Option<Address> {
    match value {
        FieldValue::Ipv4(ip) => Some(Address::Ipv4(ip)),
        FieldValue::Ipv6(ip) => Some(Address::Ipv6(ip)),
        _ => None,
    }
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
    if !is_tcp {
        let wire_len = number(layer, &udp::LENGTH).map_or(0, |len| len.saturating_sub(8));
        return Some(Input::Datagram(info, payload(packet, layer.range().end(), wire_len)));
    }
    // Emitted last by the dissector: absent if the header is damaged or cut.
    let wire_len = number(layer, &tcp::PAYLOAD_LENGTH);
    let (Some(header), Some(wire_len)) = (header, wire_len) else {
        return Some(Input::Other(info));
    };
    let payload = payload(packet, layer.range().end(), wire_len);
    Some(Input::Tcp(info, TcpSegment { number: rank, timestamp, header, payload, wire_len }))
}
