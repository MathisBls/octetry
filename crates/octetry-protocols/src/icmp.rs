//! ICMP for IPv4 (RFC 792), with path MTU discovery (RFC 1191).

use crate::{
    checksum,
    quoted::{self, QuotedFields, quoted_fields},
};
use octetry_core::{
    Base, ByteRange, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const FRAGMENTATION_NEEDED: u8 = 4;

/// Message type.
pub static TYPE: FieldSpec = FieldSpec::new("icmp.type", "Type", DEC).with_names(type_name);
/// Code, whose meaning depends on the type.
pub static CODE: FieldSpec = FieldSpec::new("icmp.code", "Code", DEC);
/// Meaning of the type and code together, present when it is known.
pub static REASON: FieldSpec = FieldSpec::new("icmp.reason", "Reason", HEX).with_names(reason_name);
/// Checksum.
pub static CHECKSUM: FieldSpec = FieldSpec::new("icmp.checksum", "Checksum", HEX);
/// What is known about the checksum.
pub static CHECKSUM_STATUS: FieldSpec =
    FieldSpec::new("icmp.checksum.status", "Checksum Status", DEC)
        .with_names(checksum::status_name);
/// Identifier of a query, usually one per program.
pub static IDENTIFIER: FieldSpec = FieldSpec::new("icmp.ident", "Identifier", HEX);
/// Sequence number of a query.
pub static SEQUENCE: FieldSpec = FieldSpec::new("icmp.seq", "Sequence Number", DEC);
/// MTU of the link that the packet did not fit.
pub static MTU: FieldSpec = FieldSpec::new("icmp.mtu", "Next-Hop MTU", DEC);
/// Better gateway, in a redirect.
pub static GATEWAY: FieldSpec = FieldSpec::new("icmp.redir_gw", "Gateway", FieldKind::Ipv4);
/// Position of the problem in the original packet.
pub static POINTER: FieldSpec = FieldSpec::new("icmp.pointer", "Pointer", DEC);
/// Originate timestamp, in milliseconds since midnight UT.
pub static ORIGINATE: FieldSpec =
    FieldSpec::new("icmp.originate_timestamp", "Originate Timestamp", DEC);
/// Receive timestamp.
pub static RECEIVE: FieldSpec = FieldSpec::new("icmp.receive_timestamp", "Receive Timestamp", DEC);
/// Transmit timestamp.
pub static TRANSMIT: FieldSpec =
    FieldSpec::new("icmp.transmit_timestamp", "Transmit Timestamp", DEC);
/// Packet that caused the error.
pub static ORIGINAL: QuotedFields = quoted_fields!("icmp", FieldKind::Ipv4);

/// Protocol description.
pub static ICMP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("icmp", "Internet Control Message Protocol", FieldKind::Protocol),
    short_name: "ICMP",
    fields: &[
        &TYPE,
        &CODE,
        &REASON,
        &CHECKSUM,
        &CHECKSUM_STATUS,
        &IDENTIFIER,
        &SEQUENCE,
        &MTU,
        &GATEWAY,
        &POINTER,
        &ORIGINATE,
        &RECEIVE,
        &TRANSMIT,
        &ORIGINAL.packet,
        &ORIGINAL.protocol,
        &ORIGINAL.source,
        &ORIGINAL.destination,
        &ORIGINAL.source_port,
        &ORIGINAL.destination_port,
    ],
};

fn type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Echo reply",
        3 => "Destination unreachable",
        4 => "Source quench",
        5 => "Redirect",
        8 => "Echo request",
        9 => "Router advertisement",
        10 => "Router solicitation",
        11 => "Time exceeded",
        12 => "Parameter problem",
        13 => "Timestamp request",
        14 => "Timestamp reply",
        _ => return None,
    })
}

/// `value` is the type followed by the code, as in the first two bytes.
fn reason_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x0300 => "network unreachable",
        0x0301 => "host unreachable",
        0x0302 => "protocol unreachable",
        0x0303 => "port unreachable",
        0x0304 => "fragmentation needed",
        0x0305 => "source route failed",
        0x0306 => "network unknown",
        0x0307 => "host unknown",
        0x0309 => "network administratively prohibited",
        0x030A => "host administratively prohibited",
        0x030B => "network unreachable for this type of service",
        0x030C => "host unreachable for this type of service",
        0x030D => "communication administratively prohibited",
        0x0500 => "for the network",
        0x0501 => "for the host",
        0x0502 => "for the type of service and network",
        0x0503 => "for the type of service and host",
        0x0B00 => "time to live expired in transit",
        0x0B01 => "fragment reassembly timed out",
        0x0C00 => "pointer indicates the error",
        0x0C01 => "required option missing",
        0x0C02 => "bad length",
        _ => return None,
    })
}

/// ICMP dissector.
pub struct Icmp;

impl Dissector for Icmp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&ICMP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let message = input;
        let (kind, code) = type_and_code(cx, &mut input, (&TYPE, &CODE, &REASON), reason_name)?;
        let (raw, range) = cx.array(&mut input, &CHECKSUM)?;
        let found = (u16::from_be_bytes(raw), range);
        // No pseudo header here, but it says that the message is whole.
        let sum = message.whole_datagram().map(|(_, data)| checksum::sum(data));
        let status = checksum::judge(cx, found, sum);
        checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, found, status);
        match kind {
            0 | 8 | 13 | 14 => {
                cx.u16(&mut input, &IDENTIFIER)?;
                cx.u16(&mut input, &SEQUENCE)?;
                if kind >= 13 {
                    for field in [&ORIGINATE, &RECEIVE, &TRANSMIT] {
                        cx.u32(&mut input, field)?;
                    }
                }
                return Ok(Next::Opaque(OpaqueReason::Data, input));
            }
            3 => {
                cx.take(&mut input, 2)?;
                if code == FRAGMENTATION_NEEDED {
                    cx.u16(&mut input, &MTU)?;
                } else {
                    cx.take(&mut input, 2)?;
                }
            }
            5 => {
                let (gateway, range) = cx.array::<4>(&mut input, &GATEWAY)?;
                cx.add(&GATEWAY, StoredValue::Ipv4(gateway.into()), range);
            }
            12 => {
                cx.u8(&mut input, &POINTER)?;
                cx.take(&mut input, 3)?;
            }
            4 | 11 => {
                cx.take(&mut input, 4)?;
            }
            _ => return Ok(Next::Opaque(OpaqueReason::Data, input)),
        }
        quoted::emit(cx, &ORIGINAL, input.captured(), input.offset());
        Ok(Next::Done)
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        write_type(layer, (&TYPE, &CODE, &REASON), type_name, reason_name, out)?;
        if let (Some(FieldValue::Unsigned(id)), Some(FieldValue::Unsigned(seq))) =
            (layer.get(&IDENTIFIER), layer.get(&SEQUENCE))
        {
            write!(out, " id=0x{id:04x} seq={seq}")?;
        }
        if let Some(FieldValue::Unsigned(mtu)) = layer.get(&MTU) {
            write!(out, ", MTU {mtu}")?;
        }
        if let Some(FieldValue::Ipv4(gateway)) = layer.get(&GATEWAY) {
            write!(out, " to {gateway}")?;
        }
        quoted::write_info(layer, &ORIGINAL, out)
    }
}

type HeaderFields = (&'static FieldSpec, &'static FieldSpec, &'static FieldSpec);

/// Reads the type and code that start every message, in both versions of ICMP.
/// `fields` are the type, the code and their meaning.
pub(crate) fn type_and_code(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    fields: HeaderFields,
    reason_name: fn(u64) -> Option<&'static str>,
) -> Result<(u8, u8), Stop> {
    let range = ByteRange::at(input.offset(), 2);
    let kind = cx.u8(input, fields.0)?;
    let code = cx.u8(input, fields.1)?;
    let reason = u16::from_be_bytes([kind, code]).into();
    if reason_name(reason).is_some() {
        cx.add(fields.2, StoredValue::Unsigned(reason), range);
    }
    Ok((kind, code))
}

/// Writes the type and, in parentheses, its reason or an unusual code.
pub(crate) fn write_type(
    layer: LayerView<'_>,
    fields: HeaderFields,
    type_name: fn(u64) -> Option<&'static str>,
    reason_name: fn(u64) -> Option<&'static str>,
    out: &mut dyn fmt::Write,
) -> fmt::Result {
    let number = |field| match layer.get(field) {
        Some(FieldValue::Unsigned(value)) => Some(value),
        _ => None,
    };
    let Some(kind) = number(fields.0) else { return Ok(()) };
    match type_name(kind) {
        Some(name) => out.write_str(name)?,
        None => write!(out, "Type {kind}")?,
    }
    match (number(fields.2).and_then(reason_name), number(fields.1)) {
        (Some(reason), _) => write!(out, " ({reason})"),
        (None, Some(code @ 1..)) => write!(out, " (code {code})"),
        _ => Ok(()),
    }
}
