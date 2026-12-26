//! ARP (RFC 826), with the probes and announcements of RFC 5227.

use octetry_core::{
    Base, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input, LayerView, Next,
    OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::{fmt, net::Ipv4Addr};

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const IPV4: u16 = 0x0800;

/// Hardware type.
pub static HARDWARE_TYPE: FieldSpec =
    FieldSpec::new("arp.hw.type", "Hardware Type", DEC).with_names(hardware_name);
/// Protocol type, an EtherType.
pub static PROTOCOL_TYPE: FieldSpec = FieldSpec::new("arp.proto.type", "Protocol Type", HEX)
    .with_names(crate::ethernet::ethertype_name);
/// Size of a hardware address.
pub static HARDWARE_SIZE: FieldSpec = FieldSpec::new("arp.hw.size", "Hardware Size", DEC);
/// Size of a protocol address.
pub static PROTOCOL_SIZE: FieldSpec = FieldSpec::new("arp.proto.size", "Protocol Size", DEC);
/// Operation.
pub static OPERATION: FieldSpec =
    FieldSpec::new("arp.opcode", "Operation", DEC).with_names(operation_name);
/// Sender MAC address.
pub static SENDER_MAC: FieldSpec =
    FieldSpec::new("arp.src.hw_mac", "Sender MAC Address", FieldKind::Mac);
/// Sender IPv4 address.
pub static SENDER_IPV4: FieldSpec =
    FieldSpec::new("arp.src.proto_ipv4", "Sender IP Address", FieldKind::Ipv4);
/// Target MAC address.
pub static TARGET_MAC: FieldSpec =
    FieldSpec::new("arp.dst.hw_mac", "Target MAC Address", FieldKind::Mac);
/// Target IPv4 address.
pub static TARGET_IPV4: FieldSpec =
    FieldSpec::new("arp.dst.proto_ipv4", "Target IP Address", FieldKind::Ipv4);
/// Sender hardware address of another kind.
pub static SENDER_HARDWARE: FieldSpec =
    FieldSpec::new("arp.src.hw", "Sender Hardware Address", FieldKind::Bytes);
/// Sender protocol address of another kind.
pub static SENDER_PROTOCOL: FieldSpec =
    FieldSpec::new("arp.src.proto", "Sender Protocol Address", FieldKind::Bytes);
/// Target hardware address of another kind.
pub static TARGET_HARDWARE: FieldSpec =
    FieldSpec::new("arp.dst.hw", "Target Hardware Address", FieldKind::Bytes);
/// Target protocol address of another kind.
pub static TARGET_PROTOCOL: FieldSpec =
    FieldSpec::new("arp.dst.proto", "Target Protocol Address", FieldKind::Bytes);

/// Protocol description.
pub static ARP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("arp", "Address Resolution Protocol", FieldKind::Protocol),
    short_name: "ARP",
    fields: &[
        &HARDWARE_TYPE,
        &PROTOCOL_TYPE,
        &HARDWARE_SIZE,
        &PROTOCOL_SIZE,
        &OPERATION,
        &SENDER_MAC,
        &SENDER_IPV4,
        &TARGET_MAC,
        &TARGET_IPV4,
        &SENDER_HARDWARE,
        &SENDER_PROTOCOL,
        &TARGET_HARDWARE,
        &TARGET_PROTOCOL,
    ],
};

/// Hardware types, shared with the ARPHRD values of Linux cooked captures.
pub(crate) fn hardware_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Ethernet",
        6 => "IEEE 802",
        15 => "Frame Relay",
        24 => "IEEE 1394",
        32 => "InfiniBand",
        _ => return None,
    })
}

fn operation_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Request",
        2 => "Reply",
        3 => "Reverse request",
        4 => "Reverse reply",
        8 => "Inverse request",
        9 => "Inverse reply",
        _ => return None,
    })
}

/// ARP dissector.
pub struct Arp;

impl Dissector for Arp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&ARP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        cx.u16(&mut input, &HARDWARE_TYPE)?;
        let protocol_type = cx.u16(&mut input, &PROTOCOL_TYPE)?;
        let hardware_size = cx.u8(&mut input, &HARDWARE_SIZE)?;
        let protocol_size = cx.u8(&mut input, &PROTOCOL_SIZE)?;
        cx.u16(&mut input, &OPERATION)?;
        // The sizes come from the packet: a MAC address is decoded only at its own size.
        let is_ipv4 = protocol_type == IPV4 && protocol_size == 4;
        for (mac, hardware, ipv4, protocol) in [
            (&SENDER_MAC, &SENDER_HARDWARE, &SENDER_IPV4, &SENDER_PROTOCOL),
            (&TARGET_MAC, &TARGET_HARDWARE, &TARGET_IPV4, &TARGET_PROTOCOL),
        ] {
            if hardware_size == 6 {
                let (address, range) = cx.array(&mut input, mac)?;
                cx.add(mac, StoredValue::Mac(address), range);
            } else {
                bytes(cx, &mut input, hardware, hardware_size)?;
            }
            if is_ipv4 {
                let (address, range) = cx.array::<4>(&mut input, ipv4)?;
                cx.add(ipv4, StoredValue::Ipv4(address.into()), range);
            } else {
                bytes(cx, &mut input, protocol, protocol_size)?;
            }
        }
        // What follows is Ethernet padding.
        Ok(Next::Opaque(OpaqueReason::Data, input.truncate(0)))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(FieldValue::Unsigned(operation)) = layer.get(&OPERATION) else { return Ok(()) };
        let (Some(FieldValue::Ipv4(sender)), Some(FieldValue::Ipv4(target))) =
            (layer.get(&SENDER_IPV4), layer.get(&TARGET_IPV4))
        else {
            return match operation_name(operation) {
                Some(name) => out.write_str(name),
                None => write!(out, "Operation {operation}"),
            };
        };
        match (operation, layer.get(&SENDER_MAC)) {
            (1 | 2, _) if sender == target => write!(out, "Announcement for {sender}"),
            (1, _) if sender == Ipv4Addr::UNSPECIFIED => {
                write!(out, "Who has {target}? (address probe)")
            }
            (1, _) => write!(out, "Who has {target}? Tell {sender}"),
            (2, Some(FieldValue::Mac(mac))) => {
                write!(out, "{sender} is at {}", octetry_core::Address::Mac(mac))
            }
            _ => match operation_name(operation) {
                Some(name) => write!(out, "{name} from {sender} to {target}"),
                None => write!(out, "Operation {operation} from {sender} to {target}"),
            },
        }
    }
}

fn bytes(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    field: &'static FieldSpec,
    size: u8,
) -> Result<(), Stop> {
    if size > 0 {
        let (_, range) = cx.take(input, size.into())?;
        cx.add(field, StoredValue::Bytes(range), range);
    }
    Ok(())
}
