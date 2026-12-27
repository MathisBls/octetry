//! LLC header of IEEE 802.3 frames (IEEE 802.2), with SNAP (RFC 1042).

use crate::support::unsigned;
use octetry_core::{
    Base, DissectionContext, Dissector, FieldKind, FieldSpec, Input, LayerView, Next, OpaqueReason,
    ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const SNAP: u8 = 0xAA;
/// Control byte of a frame without connection.
const UNNUMBERED: u8 = 0x03;

/// Destination service.
pub static DESTINATION: FieldSpec =
    FieldSpec::new("llc.dsap", "Destination Service", HEX).with_names(service_name);
/// Source service.
pub static SOURCE: FieldSpec =
    FieldSpec::new("llc.ssap", "Source Service", HEX).with_names(service_name);
/// Kind of frame.
pub static CONTROL: FieldSpec = FieldSpec::new("llc.control", "Control", HEX);
/// Organization that defines the type.
pub static ORGANIZATION: FieldSpec = FieldSpec::new("llc.oui", "Organization", HEX);
/// Type of the content.
pub static TYPE: FieldSpec =
    FieldSpec::new("llc.type", "Type", HEX).with_names(crate::ethernet::ethertype_name);

/// Protocol description.
pub static LLC: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("llc", "Logical Link Control", FieldKind::Protocol),
    short_name: "LLC",
    fields: &[&DESTINATION, &SOURCE, &CONTROL, &ORGANIZATION, &TYPE],
};

fn service_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x42 => "Spanning tree",
        0xAA => "SNAP",
        0xE0 => "NetWare",
        0xF0 => "NetBIOS",
        0xFE => "ISO network layer",
        _ => return None,
    })
}

/// LLC dissector.
pub struct Llc;

impl Dissector for Llc {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&LLC)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let service = cx.u8(&mut input, &DESTINATION)?;
        cx.u8(&mut input, &SOURCE)?;
        let control = cx.u8(&mut input, &CONTROL)?;
        if control != UNNUMBERED {
            // Frames of a connection have a second control byte.
            return Ok(Next::Opaque(OpaqueReason::Unsupported, input));
        }
        if service != SNAP {
            return Ok(Next::Protocol(Route::LlcService(service), input));
        }
        let ([a, b, c], range) = cx.array(&mut input, &ORGANIZATION)?;
        let organization = u32::from_be_bytes([0, a, b, c]);
        cx.add(&ORGANIZATION, StoredValue::Unsigned(organization.into()), range);
        let kind = cx.u16(&mut input, &TYPE)?;
        Ok(if organization == 0 {
            Next::Protocol(Route::EtherType(kind), input)
        } else {
            Next::Opaque(OpaqueReason::Unsupported, input)
        })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(service) = unsigned(layer.get(&DESTINATION)) else { return Ok(()) };
        match service_name(service) {
            Some(name) => out.write_str(name),
            None => write!(out, "Service 0x{service:02x}"),
        }
    }
}
