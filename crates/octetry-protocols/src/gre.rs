//! GRE (RFC 2784, with the key and sequence number of RFC 2890) and its variant for PPTP
//! (RFC 2637 section 4.1).

use crate::checksum;
use crate::ethernet::ethertype_name;
use crate::support::unsigned;
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const CHECKSUM_BIT: u16 = 0x8000;
/// Source routing of RFC 1701, which RFC 2784 removed.
const ROUTING_BIT: u16 = 0x4000;
const KEY_BIT: u16 = 0x2000;
const SEQUENCE_BIT: u16 = 0x1000;
const ACKNOWLEDGMENT_BIT: u16 = 0x0080;

/// Flags and version together.
pub static FLAGS: FieldSpec = FieldSpec::new("gre.flags_and_version", "Flags and Version", HEX);
/// A checksum follows.
pub static HAS_CHECKSUM: FieldSpec =
    FieldSpec::new("gre.flags.checksum", "Checksum Present", FieldKind::Bool);
/// Source routing follows.
pub static HAS_ROUTING: FieldSpec =
    FieldSpec::new("gre.flags.routing", "Routing Present", FieldKind::Bool);
/// A key follows.
pub static HAS_KEY: FieldSpec = FieldSpec::new("gre.flags.key", "Key Present", FieldKind::Bool);
/// A sequence number follows.
pub static HAS_SEQUENCE: FieldSpec =
    FieldSpec::new("gre.flags.sequence_number", "Sequence Number Present", FieldKind::Bool);
/// An acknowledgment follows, in version 1.
pub static HAS_ACKNOWLEDGMENT: FieldSpec =
    FieldSpec::new("gre.flags.ack", "Acknowledgment Present", FieldKind::Bool);
/// Version: 0, or 1 for PPTP.
pub static VERSION: FieldSpec = FieldSpec::new("gre.flags.version", "Version", DEC);
/// EtherType of the packet carried.
pub static PROTOCOL: FieldSpec =
    FieldSpec::new("gre.proto", "Protocol Type", HEX).with_names(protocol_name);
/// Checksum of the header and of the packet carried.
pub static CHECKSUM: FieldSpec = FieldSpec::new("gre.checksum", "Checksum", HEX);
/// What is known about the checksum.
pub static CHECKSUM_STATUS: FieldSpec =
    FieldSpec::new("gre.checksum.status", "Checksum Status", DEC).with_names(checksum::status_name);
/// Number that tells tunnels apart.
pub static KEY: FieldSpec = FieldSpec::new("gre.key", "Key", HEX);
/// Length of the packet carried, in version 1.
pub static PAYLOAD_LEN: FieldSpec = FieldSpec::new("gre.key.payload_length", "Payload Length", DEC);
/// Number of the call, in version 1.
pub static CALL: FieldSpec = FieldSpec::new("gre.key.call_id", "Call ID", DEC);
/// Sequence number.
pub static SEQUENCE: FieldSpec = FieldSpec::new("gre.sequence_number", "Sequence Number", DEC);
/// Highest sequence number received, in version 1.
pub static ACKNOWLEDGMENT: FieldSpec =
    FieldSpec::new("gre.ack_number", "Acknowledgment Number", DEC);

/// Protocol description.
pub static GRE: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("gre", "Generic Routing Encapsulation", FieldKind::Protocol),
    short_name: "GRE",
    fields: &[
        &FLAGS,
        &HAS_CHECKSUM,
        &HAS_ROUTING,
        &HAS_KEY,
        &HAS_SEQUENCE,
        &HAS_ACKNOWLEDGMENT,
        &VERSION,
        &PROTOCOL,
        &CHECKSUM,
        &CHECKSUM_STATUS,
        &KEY,
        &PAYLOAD_LEN,
        &CALL,
        &SEQUENCE,
        &ACKNOWLEDGMENT,
    ],
};

fn protocol_name(value: u64) -> Option<&'static str> {
    match value {
        0x6558 => Some("Ethernet"),
        0x880B => Some("PPP"),
        _ => ethertype_name(value),
    }
}

/// GRE dissector.
pub struct Gre;

impl Dissector for Gre {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&GRE)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let packet = input;
        let (raw, range) = cx.array(&mut input, &FLAGS)?;
        let flags = u16::from_be_bytes(raw);
        let version = flags & 7;
        cx.group(&FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
            for (field, bit) in [
                (&HAS_CHECKSUM, CHECKSUM_BIT),
                (&HAS_ROUTING, ROUTING_BIT),
                (&HAS_KEY, KEY_BIT),
                (&HAS_SEQUENCE, SEQUENCE_BIT),
            ] {
                let at = ByteRange::at(range.start(), 1);
                cx.add(field, StoredValue::Bool(flags & bit != 0), at);
            }
            let last = ByteRange::at(range.start().saturating_add(1), 1);
            if version == 1 {
                let present = flags & ACKNOWLEDGMENT_BIT != 0;
                cx.add(&HAS_ACKNOWLEDGMENT, StoredValue::Bool(present), last);
            }
            cx.add(&VERSION, StoredValue::Unsigned(version.into()), last);
        });
        if version > 1 {
            let found = u8::try_from(version).unwrap_or(u8::MAX);
            return Err(cx.fail(DiagnosticKind::InvalidVersion { found }, range));
        }
        let protocol = cx.u16(&mut input, &PROTOCOL)?;
        if flags & ROUTING_BIT != 0 {
            return Ok(Next::Opaque(OpaqueReason::Unsupported, input));
        }
        if flags & CHECKSUM_BIT != 0 {
            let (raw, range) = cx.array(&mut input, &CHECKSUM)?;
            let found = (u16::from_be_bytes(raw), range);
            // Without pseudo header, but its presence says that the packet is whole.
            let sum = packet.whole_datagram().map(|(_, data)| checksum::sum(data));
            let status = checksum::judge(cx, found, sum);
            checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, found, status);
            cx.take(&mut input, 2)?;
        }
        let mut payload_len = None;
        if flags & KEY_BIT != 0 {
            if version == 1 {
                payload_len = Some(cx.u16(&mut input, &PAYLOAD_LEN)?);
                cx.u16(&mut input, &CALL)?;
            } else {
                cx.u32(&mut input, &KEY)?;
            }
        }
        if flags & SEQUENCE_BIT != 0 {
            cx.u32(&mut input, &SEQUENCE)?;
        }
        if version == 1 && flags & ACKNOWLEDGMENT_BIT != 0 {
            cx.u32(&mut input, &ACKNOWLEDGMENT)?;
        }
        // In version 1, a packet may hold an acknowledgment only.
        if input.wire_len() == 0 || payload_len == Some(0) {
            return Ok(Next::Done);
        }
        Ok(Next::Protocol(Route::EtherType(protocol), input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(protocol) = unsigned(layer.get(&PROTOCOL)) else { return Ok(()) };
        match protocol_name(protocol) {
            Some(name) => write!(out, "Carries {name}"),
            None => write!(out, "Carries 0x{protocol:04x}"),
        }
    }
}
