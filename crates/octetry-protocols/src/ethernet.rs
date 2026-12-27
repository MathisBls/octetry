//! Ethernet II, with recognition of IEEE 802.3 length-delimited frames.

use octetry_core::{
    Address, Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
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

pub(crate) fn ethertype_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x0800 => "IPv4",
        0x0806 => "ARP",
        0x8035 => "RARP",
        0x8100 => "802.1Q VLAN",
        0x86dd => "IPv6",
        0x88a8 => "802.1ad VLAN",
        0x8847 => "MPLS",
        0x8863 => "PPPoE Discovery",
        0x8864 => "PPPoE Session",
        0x888e => "802.1X",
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
        type_or_length(cx, input, (&ETHERTYPE, &LENGTH), (value, range))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        write_type_or_length(layer, (&ETHERTYPE, &LENGTH), out)
    }
}

/// Emits the EtherType or length that ends an Ethernet header or a VLAN tag, and
/// leads to the payload. `fields` are the EtherType and the length.
pub(crate) fn type_or_length<'a>(
    cx: &mut DissectionContext<'_>,
    input: Input<'a>,
    fields: (&'static FieldSpec, &'static FieldSpec),
    (value, range): (u16, ByteRange),
) -> Result<Next<'a>, Stop> {
    let stored = StoredValue::Unsigned(value.into());
    if value >= MIN_ETHERTYPE {
        cx.add(fields.0, stored, range);
        return Ok(Next::Protocol(Route::EtherType(value), input));
    }
    cx.add(fields.1, stored, range);
    if value > MAX_LENGTH {
        let text = "values 1501 to 1535 are neither a length nor an EtherType";
        return Err(cx.fail(DiagnosticKind::Malformed(text), range));
    }
    let (declared, max) = (u32::from(value), input.wire_len());
    if declared > max {
        let what = "payload length";
        cx.report(DiagnosticKind::LengthOutOfRange { what, declared, min: 0, max }, range);
    }
    let content = input.truncate(declared);
    Ok(if declared == 0 { Next::Done } else { Next::Protocol(Route::LengthFrame, content) })
}

pub(crate) fn write_type_or_length(
    layer: LayerView<'_>,
    fields: (&'static FieldSpec, &'static FieldSpec),
    out: &mut dyn fmt::Write,
) -> fmt::Result {
    if let Some(FieldValue::Unsigned(value)) = layer.get(fields.0) {
        match ethertype_name(value) {
            Some(name) => write!(out, "{name} (0x{value:04x})"),
            None => write!(out, "EtherType 0x{value:04x}"),
        }
    } else if let Some(FieldValue::Unsigned(value)) = layer.get(fields.1) {
        write!(out, "IEEE 802.3 length {value}")
    } else {
        Ok(())
    }
}
