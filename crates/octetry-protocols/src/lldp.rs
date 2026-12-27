//! LLDP (IEEE 802.1AB), the basic elements.

use crate::support::{opaque, raw, within, write_value};
use octetry_core::{
    Base, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
/// Address families (IANA).
const FAMILY_IPV4: u8 = 1;
const FAMILY_IPV6: u8 = 2;

/// One element; its value is its type.
pub static TLV: FieldSpec = FieldSpec::new("lldp.tlv.type", "Element", DEC).with_names(tlv_name);
/// Length of an element.
pub static TLV_LEN: FieldSpec = FieldSpec::new("lldp.tlv.len", "Length", DEC);
/// Kind of device identifier.
pub static CHASSIS_SUBTYPE: FieldSpec =
    FieldSpec::new("lldp.chassis.subtype", "Device ID Subtype", DEC).with_names(chassis_name);
/// Device identifier.
pub static CHASSIS_ID: FieldSpec = FieldSpec::new("lldp.chassis.id", "Device ID", FieldKind::Text);
/// Device identifier that is a MAC address.
pub static CHASSIS_MAC: FieldSpec =
    FieldSpec::new("lldp.chassis.id.mac", "Device MAC Address", FieldKind::Mac);
/// Kind of port identifier.
pub static PORT_SUBTYPE: FieldSpec =
    FieldSpec::new("lldp.port.subtype", "Port ID Subtype", DEC).with_names(port_name);
/// Port identifier.
pub static PORT_ID: FieldSpec = FieldSpec::new("lldp.port.id", "Port ID", FieldKind::Text);
/// Port identifier that is a MAC address.
pub static PORT_MAC: FieldSpec =
    FieldSpec::new("lldp.port.id.mac", "Port MAC Address", FieldKind::Mac);
/// Time during which the information is valid.
pub static TTL: FieldSpec = FieldSpec::new("lldp.time_to_live", "Time to Live (seconds)", DEC);
/// Description of the port.
pub static PORT_DESCRIPTION: FieldSpec =
    FieldSpec::new("lldp.port.desc", "Port Description", FieldKind::Text);
/// Name of the device.
pub static SYSTEM_NAME: FieldSpec =
    FieldSpec::new("lldp.tlv.system.name", "System Name", FieldKind::Text);
/// Description of the device.
pub static SYSTEM_DESCRIPTION: FieldSpec =
    FieldSpec::new("lldp.tlv.system.desc", "System Description", FieldKind::Text);
/// What the device can do.
pub static CAPABILITIES: FieldSpec = FieldSpec::new("lldp.tlv.system_cap", "Capabilities", HEX);
/// What the device does now.
pub static ENABLED: FieldSpec =
    FieldSpec::new("lldp.tlv.enable_system_cap", "Enabled Capabilities", HEX);
/// Has bridging (switch).
pub static BRIDGE: FieldSpec =
    FieldSpec::new("lldp.tlv.system_cap.bridge", "Switch", FieldKind::Bool);
/// Is a Wi-Fi access point.
pub static ACCESS_POINT: FieldSpec =
    FieldSpec::new("lldp.tlv.system_cap.wlan_access_pt", "Wi-Fi Access Point", FieldKind::Bool);
/// Is a router.
pub static ROUTER: FieldSpec =
    FieldSpec::new("lldp.tlv.system_cap.router", "Router", FieldKind::Bool);
/// Is a telephone.
pub static TELEPHONE: FieldSpec =
    FieldSpec::new("lldp.tlv.system_cap.telephone", "Telephone", FieldKind::Bool);
/// Kind of management address.
pub static MANAGEMENT_FAMILY: FieldSpec =
    FieldSpec::new("lldp.mgn.address.subtype", "Management Address Family", DEC)
        .with_names(family_name);
/// IPv4 address to manage the device.
pub static MANAGEMENT_IPV4: FieldSpec =
    FieldSpec::new("lldp.mgn.addr.ip4", "Management Address", FieldKind::Ipv4);
/// IPv6 address to manage the device.
pub static MANAGEMENT_IPV6: FieldSpec =
    FieldSpec::new("lldp.mgn.addr.ip6", "Management Address", FieldKind::Ipv6);
/// Another address to manage the device.
pub static MANAGEMENT_OTHER: FieldSpec =
    FieldSpec::new("lldp.mgn.addr.hex", "Management Address", FieldKind::Bytes);
/// Numbering of the interface.
pub static INTERFACE_SUBTYPE: FieldSpec =
    FieldSpec::new("lldp.mgn.interface.subtype", "Interface Numbering", DEC)
        .with_names(numbering_name);
/// Interface number.
pub static INTERFACE_NUMBER: FieldSpec =
    FieldSpec::new("lldp.mgn.interface.number", "Interface Number", DEC);
/// Object identifier of the device.
pub static OBJECT_ID: FieldSpec =
    FieldSpec::new("lldp.mgn.object.id", "Object Identifier", FieldKind::Bytes);
/// Organization that defined an element.
pub static ORGANIZATION: FieldSpec =
    FieldSpec::new("lldp.orgtlv.oui", "Organization Code", FieldKind::Bytes);
/// Kind of element, for this organization.
pub static ORGANIZATION_SUBTYPE: FieldSpec =
    FieldSpec::new("lldp.orgtlv.subtype", "Organization Subtype", DEC);
/// Content that is not decoded.
pub static CONTENT: FieldSpec = FieldSpec::new("lldp.unknown_subtype", "Content", FieldKind::Bytes);

/// Protocol description.
pub static LLDP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("lldp", "Link Layer Discovery Protocol", FieldKind::Protocol),
    short_name: "LLDP",
    fields: &[
        &TLV,
        &TLV_LEN,
        &CHASSIS_SUBTYPE,
        &CHASSIS_ID,
        &CHASSIS_MAC,
        &PORT_SUBTYPE,
        &PORT_ID,
        &PORT_MAC,
        &TTL,
        &PORT_DESCRIPTION,
        &SYSTEM_NAME,
        &SYSTEM_DESCRIPTION,
        &CAPABILITIES,
        &ENABLED,
        &BRIDGE,
        &ACCESS_POINT,
        &ROUTER,
        &TELEPHONE,
        &MANAGEMENT_FAMILY,
        &MANAGEMENT_IPV4,
        &MANAGEMENT_IPV6,
        &MANAGEMENT_OTHER,
        &INTERFACE_SUBTYPE,
        &INTERFACE_NUMBER,
        &OBJECT_ID,
        &ORGANIZATION,
        &ORGANIZATION_SUBTYPE,
        &CONTENT,
    ],
};

fn tlv_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "End",
        1 => "Device ID",
        2 => "Port ID",
        3 => "Time to live",
        4 => "Port description",
        5 => "System name",
        6 => "System description",
        7 => "System capabilities",
        8 => "Management address",
        127 => "Organization specific",
        _ => return None,
    })
}

fn chassis_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Chassis component",
        2 => "Interface alias",
        3 => "Port component",
        4 => "MAC address",
        5 => "Network address",
        6 => "Interface name",
        7 => "Locally assigned",
        _ => return None,
    })
}

fn port_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Interface alias",
        2 => "Port component",
        3 => "MAC address",
        4 => "Network address",
        5 => "Interface name",
        6 => "Agent circuit ID",
        7 => "Locally assigned",
        _ => return None,
    })
}

fn family_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "IPv4",
        2 => "IPv6",
        6 => "MAC address",
        _ => return None,
    })
}

fn numbering_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Unknown",
        2 => "Interface index",
        3 => "System port number",
        _ => return None,
    })
}

/// LLDP dissector.
pub struct Lldp;

impl Dissector for Lldp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&LLDP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        while input.wire_len() > 0 {
            let (header, at) = cx.array(&mut input, &TLV)?;
            // 7 bits of type, 9 bits of length.
            let header = u16::from_be_bytes(header);
            let (kind, len) = (header >> 9, u32::from(header & 0x1FF));
            cx.group_from(&TLV, StoredValue::Unsigned(kind.into()), at.start(), |cx| {
                cx.add(&TLV_LEN, StoredValue::Unsigned(len.into()), at);
                within(cx, &mut input, len, |cx, body| element(cx, body, kind))
            })?;
            if kind == 0 {
                break;
            }
        }
        // What follows is Ethernet padding.
        Ok(Next::Opaque(OpaqueReason::Data, input.truncate(0)))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let mut separator = "";
        for fields in [&[&SYSTEM_NAME][..], &[&PORT_ID, &PORT_MAC]] {
            if let Some(value) = fields.iter().find_map(|spec| layer.get(spec)) {
                out.write_str(separator)?;
                separator = ", port ";
                match value {
                    FieldValue::Mac(mac) => write!(out, "{}", octetry_core::Address::Mac(mac))?,
                    value => write_value(out, value)?,
                }
            }
        }
        Ok(())
    }
}

fn element(cx: &mut DissectionContext<'_>, body: &mut Input<'_>, kind: u16) -> Result<(), Stop> {
    match kind {
        1 => {
            let subtype = cx.u8(body, &CHASSIS_SUBTYPE)?;
            identifier(cx, body, subtype == 4, (&CHASSIS_MAC, &CHASSIS_ID))
        }
        2 => {
            let subtype = cx.u8(body, &PORT_SUBTYPE)?;
            identifier(cx, body, subtype == 3, (&PORT_MAC, &PORT_ID))
        }
        3 => cx.u16(body, &TTL).map(drop),
        4 => text(cx, body, &PORT_DESCRIPTION),
        5 => text(cx, body, &SYSTEM_NAME),
        6 => text(cx, body, &SYSTEM_DESCRIPTION),
        7 => {
            for field in [&CAPABILITIES, &ENABLED] {
                let (raw, range) = cx.array(body, field)?;
                let bits = u16::from_be_bytes(raw);
                cx.group(field, StoredValue::Unsigned(bits.into()), range, |cx| {
                    for (field, bit) in
                        [(&BRIDGE, 2), (&ACCESS_POINT, 3), (&ROUTER, 4), (&TELEPHONE, 5)]
                    {
                        cx.add(field, StoredValue::Bool(bits >> bit & 1 == 1), range);
                    }
                });
            }
            Ok(())
        }
        8 => management(cx, body),
        127 => {
            raw(cx, body, &ORGANIZATION, 3, StoredValue::Bytes)?;
            cx.u8(body, &ORGANIZATION_SUBTYPE)?;
            let len = body.wire_len();
            opaque(cx, body, &CONTENT, len)
        }
        _ => {
            let len = body.wire_len();
            opaque(cx, body, &CONTENT, len)
        }
    }
}

fn identifier(
    cx: &mut DissectionContext<'_>,
    body: &mut Input<'_>,
    is_mac: bool,
    (mac, other): (&'static FieldSpec, &'static FieldSpec),
) -> Result<(), Stop> {
    if is_mac && body.wire_len() == 6 {
        let (address, range) = cx.array(body, mac)?;
        cx.add(mac, StoredValue::Mac(address), range);
        return Ok(());
    }
    text(cx, body, other)
}

/// Text up to the end of the element.
fn text(
    cx: &mut DissectionContext<'_>,
    body: &mut Input<'_>,
    field: &'static FieldSpec,
) -> Result<(), Stop> {
    let len = body.wire_len();
    raw(cx, body, field, len, StoredValue::Text).map(drop)
}

fn management(cx: &mut DissectionContext<'_>, body: &mut Input<'_>) -> Result<(), Stop> {
    let ([len], at) = cx.array(body, &MANAGEMENT_FAMILY)?;
    // The length covers the family, which is therefore missing when it is zero.
    let Some(len) = len.checked_sub(1) else {
        let text = "management address without address family";
        return Err(cx.fail(DiagnosticKind::Malformed(text), at));
    };
    let family = cx.u8(body, &MANAGEMENT_FAMILY)?;
    match (family, len) {
        (FAMILY_IPV4, 4) => {
            let (address, range) = cx.array::<4>(body, &MANAGEMENT_IPV4)?;
            cx.add(&MANAGEMENT_IPV4, StoredValue::Ipv4(address.into()), range);
        }
        (FAMILY_IPV6, 16) => {
            let (address, range) = cx.array::<16>(body, &MANAGEMENT_IPV6)?;
            cx.add(&MANAGEMENT_IPV6, StoredValue::Ipv6(address.into()), range);
        }
        _ => {
            raw(cx, body, &MANAGEMENT_OTHER, len.into(), StoredValue::Bytes)?;
        }
    }
    cx.u8(body, &INTERFACE_SUBTYPE)?;
    cx.u32(body, &INTERFACE_NUMBER)?;
    let ([len], _) = cx.array(body, &OBJECT_ID)?;
    if len > 0 {
        raw(cx, body, &OBJECT_ID, len.into(), StoredValue::Bytes)?;
    }
    Ok(())
}
