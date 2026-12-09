//! Ethernet II, with recognition of IEEE 802.3 length-delimited frames.

use octetry_core::{
    Address, Base, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue,
    Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

/// Destination address.
pub static DESTINATION: FieldSpec =
    FieldSpec::new("eth.dst", "Destination", FieldKind::Mac).with_aliases(&["eth.addr"]);
/// Source address.
pub static SOURCE: FieldSpec =
    FieldSpec::new("eth.src", "Source", FieldKind::Mac).with_aliases(&["eth.addr"]);
/// EtherType (values from 0x0600).
pub static ETHERTYPE: FieldSpec =
    FieldSpec::new("eth.type", "EtherType", FieldKind::Unsigned(Base::Hex))
        .with_names(ethertype_name);
/// Payload length (values up to 1500).
pub static LENGTH: FieldSpec = FieldSpec::new("eth.len", "Length", FieldKind::Unsigned(Base::Dec));

/// Protocol description.
pub static ETHERNET: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("eth", "Ethernet II", FieldKind::Protocol),
    short_name: "Ethernet",
    fields: &[&DESTINATION, &SOURCE, &ETHERTYPE, &LENGTH],
};

const MAX_LENGTH: u16 = 1500;
const MIN_ETHERTYPE: u16 = 0x0600;

fn ethertype_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x8100 => "802.1Q VLAN",
        0x86dd => "IPv6",
        0x88a8 => "802.1ad VLAN",
        0x88cc => "LLDP",
        _ => return None,
    })
}

/// Ethernet dissector.
pub struct Ethernet;

impl Dissector for Ethernet {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&ETHERNET)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let (dst, range) = cx.array::<6>(&mut input, &DESTINATION)?;
        cx.add(&DESTINATION, StoredValue::Mac(dst), range);
        let (src, range) = cx.array::<6>(&mut input, &SOURCE)?;
        cx.add(&SOURCE, StoredValue::Mac(src), range);
        cx.set_addresses(Address::Mac(src), Address::Mac(dst));

        let (raw, range) = cx.array::<2>(&mut input, &ETHERTYPE)?;
        let value = u16::from_be_bytes(raw);
        let stored = StoredValue::Unsigned(value.into());
        if value >= MIN_ETHERTYPE {
            cx.add(&ETHERTYPE, stored, range);
            return Ok(Next::Protocol(Route::EtherType(value), input));
        }
        cx.add(&LENGTH, stored, range);
        if value > MAX_LENGTH {
            // 1501 to 1535 is neither a length nor an EtherType.
            return Err(cx.fail(DiagnosticKind::MalformedField, range));
        }
        let declared = u32::from(value);
        if declared > input.wire_len() {
            let kind = DiagnosticKind::InvalidLength { declared, min: 0, max: input.wire_len() };
            cx.report(kind, range);
        }
        Ok(Next::Opaque(OpaqueReason::Unsupported, input.truncate(declared)))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        if let Some(FieldValue::Unsigned(value)) = layer.get(&ETHERTYPE) {
            match ethertype_name(value) {
                Some(name) => write!(out, "{name} (0x{value:04x})"),
                None => write!(out, "EtherType 0x{value:04x}"),
            }
        } else if let Some(FieldValue::Unsigned(value)) = layer.get(&LENGTH) {
            write!(out, "IEEE 802.3 length {value}")
        } else {
            Ok(())
        }
    }
}
