//! IPv6 (RFC 8200), with DSCP (RFC 2474) and ECN (RFC 3168). Extension headers are
//! separate layers, in [`crate::ipv6_ext`] and [`crate::ah`].

use crate::ipv4::{ecn_name, protocol_name};
use octetry_core::{
    Address, Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, PseudoHeader,
    Route, Stop, StoredValue,
};
use std::{fmt, net::Ipv6Addr};

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HOP_BY_HOP: u8 = 0;
const NO_NEXT_HEADER: u8 = 59;

/// Version.
pub static VERSION: FieldSpec = FieldSpec::new("ipv6.version", "Version", DEC);
/// Differentiated services code point.
pub static DSCP: FieldSpec = FieldSpec::new("ipv6.tclass.dscp", "DSCP", DEC);
/// Explicit congestion notification.
pub static ECN: FieldSpec = FieldSpec::new("ipv6.tclass.ecn", "ECN", DEC).with_names(ecn_name);
/// Flow label.
pub static FLOW_LABEL: FieldSpec =
    FieldSpec::new("ipv6.flow", "Flow Label", FieldKind::Unsigned(Base::Hex));
/// Length of what follows the fixed header, extension headers included.
pub static PAYLOAD_LENGTH: FieldSpec = FieldSpec::new("ipv6.plen", "Payload Length", DEC);
/// Protocol of the next header.
pub static NEXT_HEADER: FieldSpec =
    FieldSpec::new("ipv6.nxt", "Next Header", DEC).with_names(protocol_name);
/// Hop limit.
pub static HOP_LIMIT: FieldSpec = FieldSpec::new("ipv6.hlim", "Hop Limit", DEC);
/// Source address.
pub static SOURCE: FieldSpec =
    FieldSpec::new("ipv6.src", "Source Address", FieldKind::Ipv6).with_aliases(&["ipv6.addr"]);
/// Destination address.
pub static DESTINATION: FieldSpec =
    FieldSpec::new("ipv6.dst", "Destination Address", FieldKind::Ipv6).with_aliases(&["ipv6.addr"]);

/// Protocol description.
pub static IPV6: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ipv6", "Internet Protocol Version 6", FieldKind::Protocol),
    short_name: "IPv6",
    fields: &[
        &VERSION,
        &DSCP,
        &ECN,
        &FLOW_LABEL,
        &PAYLOAD_LENGTH,
        &NEXT_HEADER,
        &HOP_LIMIT,
        &SOURCE,
        &DESTINATION,
    ],
};

/// Leads to the header announced by `protocol`.
pub(crate) fn next_header(protocol: u8, input: Input<'_>) -> Next<'_> {
    if protocol == NO_NEXT_HEADER {
        Next::Opaque(OpaqueReason::Data, input)
    } else {
        Next::Protocol(Route::IpProtocol(protocol), input)
    }
}

/// Writes the name or number of a next header.
pub(crate) fn write_next_header(value: u64, out: &mut dyn fmt::Write) -> fmt::Result {
    match protocol_name(value) {
        Some(name) => write!(out, "{name} ({value})"),
        None => write!(out, "IP protocol {value}"),
    }
}

/// IPv6 dissector.
pub struct Ipv6;

impl Dissector for Ipv6 {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&IPV6)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        // The version is read alone first, so that a cut packet still gives it.
        let mut start = input;
        let ([first], range) = cx.array(&mut start, &VERSION)?;
        let version = first >> 4;
        cx.add(&VERSION, StoredValue::Unsigned(version.into()), range);
        if version != 6 {
            return Err(cx.fail(DiagnosticKind::InvalidVersion { found: version }, range));
        }
        let (raw, range) = cx.array(&mut input, &FLOW_LABEL)?;
        let word = u32::from_be_bytes(raw);
        let traffic_class = ByteRange::at(range.start(), 2);
        cx.add(&DSCP, StoredValue::Unsigned((word >> 22 & 0x3F).into()), traffic_class);
        let ecn_range = ByteRange::at(range.start().saturating_add(1), 1);
        cx.add(&ECN, StoredValue::Unsigned((word >> 20 & 0b11).into()), ecn_range);
        let flow_range = ByteRange::at(range.start().saturating_add(1), 3);
        cx.add(&FLOW_LABEL, StoredValue::Unsigned((word & 0xF_FFFF).into()), flow_range);

        let length_range = ByteRange::at(input.offset(), 2);
        let declared = u32::from(cx.u16(&mut input, &PAYLOAD_LENGTH)?);
        let next = cx.u8(&mut input, &NEXT_HEADER)?;
        cx.u8(&mut input, &HOP_LIMIT)?;
        let (src, range) = cx.array::<16>(&mut input, &SOURCE)?;
        let src = Ipv6Addr::from(src);
        cx.add(&SOURCE, StoredValue::Ipv6(src), range);
        let (dst, range) = cx.array::<16>(&mut input, &DESTINATION)?;
        let dst = Ipv6Addr::from(dst);
        cx.add(&DESTINATION, StoredValue::Ipv6(dst), range);
        cx.set_addresses(Address::Ipv6(src), Address::Ipv6(dst));

        let max = input.wire_len();
        // Zero is valid without payload, or with the jumbo payload option (RFC 2675).
        if declared == 0 && next != NO_NEXT_HEADER && max > 0 {
            if next != HOP_BY_HOP {
                // Seen on captures taken before segmentation offload.
                let text = "payload length is zero, using the frame length";
                cx.report(DiagnosticKind::Anomaly(text), length_range);
            }
            return Ok(next_header(next, input.with_pseudo_header(None)));
        }
        if declared > max {
            let what = "payload length";
            let kind = DiagnosticKind::LengthOutOfRange { what, declared, min: 0, max };
            cx.report(kind, length_range);
        }
        // A wrong length leaves the end of the datagram unknown.
        let addresses = (declared <= max).then_some(PseudoHeader::V6 { src, dst });
        Ok(next_header(next, input.truncate(declared).with_pseudo_header(addresses)))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        match layer.get(&NEXT_HEADER) {
            Some(FieldValue::Unsigned(next)) => write_next_header(next, out),
            _ => Ok(()),
        }
    }
}
