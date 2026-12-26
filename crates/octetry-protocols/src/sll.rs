//! Linux cooked captures (LINKTYPE_LINUX_SLL and LINKTYPE_LINUX_SLL2), made on the
//! "any" pseudo-interface. They keep the source link address only.

use octetry_core::{
    Base, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input, LayerView, Next,
    OpaqueReason, ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const MIN_ETHERTYPE: u16 = 0x0600;
/// ARPHRD_NETLINK: the protocol field is then not an EtherType.
const NETLINK: u16 = 824;

/// Direction of the packet.
pub static PACKET_TYPE: FieldSpec =
    FieldSpec::new("sll.pkttype", "Packet Type", DEC).with_names(packet_type_name);
/// Kind of interface (ARPHRD).
pub static HARDWARE_TYPE: FieldSpec =
    FieldSpec::new("sll.hatype", "Hardware Type", DEC).with_names(hardware_name);
/// Length of the source link address, which may exceed the 8 bytes kept.
pub static ADDRESS_LENGTH: FieldSpec = FieldSpec::new("sll.halen", "Link Address Length", DEC);
/// Source MAC address.
pub static SOURCE_MAC: FieldSpec = FieldSpec::new("sll.src.eth", "Source", FieldKind::Mac);
/// Source link address of another size.
pub static SOURCE_OTHER: FieldSpec = FieldSpec::new("sll.src.other", "Source", FieldKind::Bytes);
/// EtherType, or a Linux value below 0x0600.
pub static PROTOCOL: FieldSpec =
    FieldSpec::new("sll.etype", "Protocol", HEX).with_names(crate::ethernet::ethertype_name);
/// Interface index (version 2 only).
pub static INTERFACE: FieldSpec = FieldSpec::new("sll.ifindex", "Interface Index", DEC);

/// Protocol description, shared by both versions.
pub static SLL: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("sll", "Linux Cooked Capture", FieldKind::Protocol),
    short_name: "SLL",
    fields: &[
        &PACKET_TYPE,
        &HARDWARE_TYPE,
        &ADDRESS_LENGTH,
        &SOURCE_MAC,
        &SOURCE_OTHER,
        &PROTOCOL,
        &INTERFACE,
    ],
};

fn packet_type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "To this host",
        1 => "Broadcast",
        2 => "Multicast",
        3 => "To another host",
        4 => "Sent by this host",
        _ => return None,
    })
}

fn hardware_name(value: u64) -> Option<&'static str> {
    Some(match value {
        512 => "PPP",
        768 => "IP-in-IP tunnel",
        772 => "Loopback",
        776 => "IPv6-in-IPv4 tunnel",
        778 => "GRE tunnel",
        824 => "Netlink",
        65534 => "No link layer",
        _ => return crate::arp::hardware_name(value),
    })
}

/// Version 1, 16 bytes.
pub struct Sll;

impl Dissector for Sll {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&SLL)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        cx.u16(&mut input, &PACKET_TYPE)?;
        let hardware = cx.u16(&mut input, &HARDWARE_TYPE)?;
        let len = cx.u16(&mut input, &ADDRESS_LENGTH)?;
        source_address(cx, &mut input, len)?;
        let protocol = cx.u16(&mut input, &PROTOCOL)?;
        Ok(payload(hardware, protocol, input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        write_protocol(layer, out)
    }
}

/// Version 2, 20 bytes.
pub struct Sll2;

impl Dissector for Sll2 {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&SLL)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let protocol = cx.u16(&mut input, &PROTOCOL)?;
        // Reserved.
        cx.take(&mut input, 2)?;
        cx.u32(&mut input, &INTERFACE)?;
        let hardware = cx.u16(&mut input, &HARDWARE_TYPE)?;
        cx.u8(&mut input, &PACKET_TYPE)?;
        let len = cx.u8(&mut input, &ADDRESS_LENGTH)?;
        source_address(cx, &mut input, len.into())?;
        Ok(payload(hardware, protocol, input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        write_protocol(layer, out)
    }
}

/// The address occupies 8 bytes, whatever its length.
fn source_address(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    len: u16,
) -> Result<(), Stop> {
    let mut address = *input;
    cx.take(input, 8)?;
    if len == 6 {
        let (mac, range) = cx.array(&mut address, &SOURCE_MAC)?;
        cx.add(&SOURCE_MAC, StoredValue::Mac(mac), range);
    } else if len > 0 {
        let (_, range) = cx.take(&mut address, len.min(8).into())?;
        cx.add(&SOURCE_OTHER, StoredValue::Bytes(range), range);
    }
    Ok(())
}

fn payload(hardware: u16, protocol: u16, input: Input<'_>) -> Next<'_> {
    if hardware == NETLINK || protocol < MIN_ETHERTYPE {
        Next::Opaque(OpaqueReason::Unsupported, input)
    } else {
        Next::Protocol(Route::EtherType(protocol), input)
    }
}

fn write_protocol(layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
    match layer.get(&PROTOCOL) {
        Some(FieldValue::Unsigned(value)) => match crate::ethernet::ethertype_name(value) {
            Some(name) => write!(out, "{name} (0x{value:04x})"),
            None => write!(out, "Protocol 0x{value:04x}"),
        },
        _ => Ok(()),
    }
}
