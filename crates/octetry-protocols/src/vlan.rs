//! VLAN tags: IEEE 802.1Q, including the service tags of 802.1ad.

use crate::ethernet::{type_or_length, write_type_or_length};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const RESERVED_ID: u16 = 0x0FFF;

/// Priority code point.
pub static PRIORITY: FieldSpec =
    FieldSpec::new("vlan.priority", "Priority", DEC).with_names(priority_name);
/// Drop eligible indicator.
pub static DROP_ELIGIBLE: FieldSpec = FieldSpec::new("vlan.dei", "Drop Eligible", FieldKind::Bool);
/// VLAN identifier.
pub static ID: FieldSpec = FieldSpec::new("vlan.id", "VLAN ID", DEC);
/// EtherType of the payload.
pub static ETHERTYPE: FieldSpec =
    FieldSpec::new("vlan.etype", "EtherType", FieldKind::Unsigned(Base::Hex))
        .with_names(crate::ethernet::ethertype_name);
/// Payload length, for a tagged IEEE 802.3 frame.
pub static LENGTH: FieldSpec = FieldSpec::new("vlan.len", "Length", DEC);

/// Protocol description.
pub static VLAN: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("vlan", "VLAN Tag", FieldKind::Protocol),
    short_name: "VLAN",
    fields: &[&PRIORITY, &DROP_ELIGIBLE, &ID, &ETHERTYPE, &LENGTH],
};

fn priority_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Best effort",
        1 => "Background",
        2 => "Excellent effort",
        3 => "Critical applications",
        4 => "Video",
        5 => "Voice",
        6 => "Internetwork control",
        7 => "Network control",
        _ => return None,
    })
}

/// VLAN tag dissector. Stacked tags are as many layers.
pub struct Vlan;

impl Dissector for Vlan {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&VLAN)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let (raw, range) = cx.array(&mut input, &ID)?;
        let tag = u16::from_be_bytes(raw);
        let first = ByteRange::at(range.start(), 1);
        cx.add(&PRIORITY, StoredValue::Unsigned((tag >> 13).into()), first);
        cx.add(&DROP_ELIGIBLE, StoredValue::Bool(tag & 0x1000 != 0), first);
        let id = tag & 0x0FFF;
        cx.add(&ID, StoredValue::Unsigned(id.into()), range);
        if id == RESERVED_ID {
            cx.report(DiagnosticKind::Anomaly("VLAN ID 4095 is reserved"), range);
        }
        let (raw, range) = cx.array(&mut input, &ETHERTYPE)?;
        type_or_length(cx, input, (&ETHERTYPE, &LENGTH), (u16::from_be_bytes(raw), range))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        if let Some(FieldValue::Unsigned(id)) = layer.get(&ID) {
            write!(out, "VLAN {id} ")?;
        }
        write_type_or_length(layer, (&ETHERTYPE, &LENGTH), out)
    }
}
