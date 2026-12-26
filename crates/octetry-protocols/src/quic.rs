//! QUIC packet headers (RFC 8999, 9000, 9369).
//!
//! Only what is sent in clear is decoded. Everything under header or packet protection,
//! packet numbers included, is shown as protected bytes.

use crate::support::{children, first, len32, opaque, raw, unsigned};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const LONG_HEADER: u8 = 0x80;
const FIXED_BIT: u8 = 0x40;
const VERSION_1: u32 = 1;
const VERSION_2: u32 = 0x6B33_43CF;
/// Longest connection ID in versions 1 and 2.
const MAX_CONNECTION_ID: u8 = 20;
const INTEGRITY_TAG_LEN: u32 = 16;
/// Packets named in the summary.
const MAX_SUMMARY_PACKETS: usize = 4;

/// One of the packets of a datagram.
pub static PACKET: FieldSpec = FieldSpec::new("quic.packet", "Packet", FieldKind::Group);
/// Header form: 1 is long.
pub static HEADER_FORM: FieldSpec =
    FieldSpec::new("quic.header_form", "Header Form", DEC).with_names(form_name);
/// Fixed bit.
pub static FIXED: FieldSpec = FieldSpec::new("quic.fixed_bit", "Fixed Bit", FieldKind::Bool);
/// Latency spin bit of a short header.
pub static SPIN: FieldSpec = FieldSpec::new("quic.spin_bit", "Spin Bit", FieldKind::Bool);
/// Version.
pub static VERSION: FieldSpec =
    FieldSpec::new("quic.version", "Version", HEX).with_names(version_name);
/// Packet type in version 1.
pub static TYPE_V1: FieldSpec =
    FieldSpec::new("quic.long.packet_type", "Packet Type", DEC).with_names(type_v1_name);
/// Packet type in version 2, which numbers them otherwise.
pub static TYPE_V2: FieldSpec =
    FieldSpec::new("quic.long.packet_type_v2", "Packet Type", DEC).with_names(type_v2_name);
/// Destination connection ID length.
pub static DCID_LENGTH: FieldSpec =
    FieldSpec::new("quic.dcil", "Destination Connection ID Length", DEC);
/// Destination connection ID.
pub static DCID: FieldSpec =
    FieldSpec::new("quic.dcid", "Destination Connection ID", FieldKind::Bytes);
/// Source connection ID length.
pub static SCID_LENGTH: FieldSpec = FieldSpec::new("quic.scil", "Source Connection ID Length", DEC);
/// Source connection ID.
pub static SCID: FieldSpec = FieldSpec::new("quic.scid", "Source Connection ID", FieldKind::Bytes);
/// Version offered by a Version Negotiation packet.
pub static SUPPORTED_VERSION: FieldSpec =
    FieldSpec::new("quic.supported_version", "Supported Version", HEX).with_names(version_name);
/// Token length.
pub static TOKEN_LENGTH: FieldSpec = FieldSpec::new("quic.token_length", "Token Length", DEC);
/// Token of an Initial packet.
pub static TOKEN: FieldSpec = FieldSpec::new("quic.token", "Token", FieldKind::Bytes);
/// Length of the packet number and payload.
pub static LENGTH: FieldSpec = FieldSpec::new("quic.length", "Length", DEC);
/// Protected packet number and payload.
pub static PROTECTED: FieldSpec =
    FieldSpec::new("quic.protected", "Protected Packet Number and Payload", FieldKind::Bytes);
/// Token of a Retry packet.
pub static RETRY_TOKEN: FieldSpec =
    FieldSpec::new("quic.retry_token", "Retry Token", FieldKind::Bytes);
/// Retry integrity tag, not verified.
pub static RETRY_TAG: FieldSpec =
    FieldSpec::new("quic.retry_integrity_tag", "Retry Integrity Tag", FieldKind::Bytes);
/// Rest of a packet whose version is unknown.
pub static VERSION_SPECIFIC: FieldSpec =
    FieldSpec::new("quic.version_specific", "Version-Specific Data", FieldKind::Bytes);

/// Protocol description.
pub static QUIC: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("quic", "QUIC", FieldKind::Protocol),
    short_name: "QUIC",
    fields: &[
        &PACKET,
        &HEADER_FORM,
        &FIXED,
        &SPIN,
        &VERSION,
        &TYPE_V1,
        &TYPE_V2,
        &DCID_LENGTH,
        &DCID,
        &SCID_LENGTH,
        &SCID,
        &SUPPORTED_VERSION,
        &TOKEN_LENGTH,
        &TOKEN,
        &LENGTH,
        &PROTECTED,
        &RETRY_TOKEN,
        &RETRY_TAG,
        &VERSION_SPECIFIC,
    ],
};

/// QUIC dissector.
pub struct Quic;

impl Dissector for Quic {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&QUIC)
    }

    /// Other protocols, such as DTLS, share UDP port 443.
    fn accepts(&self, input: Input<'_>) -> bool {
        input.captured().first().is_some_and(|b| b & (LONG_HEADER | FIXED_BIT) != 0)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        // Each turn consumes at least the first byte of a packet.
        while let Some(&head) = input.captured().first() {
            if head & LONG_HEADER != 0 {
                cx.group_from(&PACKET, StoredValue::None, input.offset(), |cx| {
                    long_packet(cx, &mut input)
                })?;
            } else if head & FIXED_BIT != 0 {
                cx.group_from(&PACKET, StoredValue::None, input.offset(), |cx| {
                    let (_, at) = cx.take(&mut input, 1)?;
                    emit_form(cx, head, at);
                    cx.add(&SPIN, StoredValue::Bool(head & 0x20 != 0), at);
                    Ok(())
                })?;
                // The length of the connection ID is known to the endpoints only.
                return Ok(Next::Opaque(OpaqueReason::Encrypted, input));
            } else {
                // Padding of the datagram, or something else.
                return Ok(Next::Opaque(OpaqueReason::Data, input));
            }
        }
        if input.wire_len() > 0 {
            cx.take(&mut input, 1)?;
        }
        Ok(Next::Done)
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        for (index, packet) in children(layer, &PACKET).enumerate() {
            if index == MAX_SUMMARY_PACKETS {
                return out.write_str(", …");
            }
            if index > 0 {
                out.write_str(", ")?;
            }
            let v1 = unsigned(first(packet, &TYPE_V1)).and_then(type_v1_name);
            let v2 = unsigned(first(packet, &TYPE_V2)).and_then(type_v2_name);
            let name = match (v1.or(v2), unsigned(first(packet, &VERSION))) {
                (Some(name), _) => name,
                (None, Some(0)) => "Version Negotiation",
                (None, Some(_)) => "Unknown Version",
                (None, None) if unsigned(first(packet, &HEADER_FORM)) == Some(0) => "Protected",
                (None, None) => "Long Header",
            };
            out.write_str(name)?;
        }
        if let Some(FieldValue::Bytes(id @ [_, ..])) = layer.get(&DCID) {
            out.write_str(" DCID=")?;
            for byte in id.iter().take(MAX_CONNECTION_ID.into()) {
                write!(out, "{byte:02x}")?;
            }
        }
        Ok(())
    }
}

fn emit_form(cx: &mut DissectionContext<'_>, head: u8, at: ByteRange) {
    cx.add(&HEADER_FORM, StoredValue::Unsigned((head >> 7).into()), at);
    cx.add(&FIXED, StoredValue::Bool(head & FIXED_BIT != 0), at);
}

fn long_packet(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    let ([head], at) = cx.array(input, &HEADER_FORM)?;
    emit_form(cx, head, at);
    let version = cx.u32(input, &VERSION)?;
    let known = matches!(version, VERSION_1 | VERSION_2);
    let kind = head >> 4 & 3;
    if known {
        let spec = if version == VERSION_1 { &TYPE_V1 } else { &TYPE_V2 };
        cx.add(spec, StoredValue::Unsigned(kind.into()), at);
        if head & FIXED_BIT == 0 {
            // Allowed only between endpoints that agreed to it (RFC 9287).
            cx.report(DiagnosticKind::Anomaly("QUIC fixed bit is clear"), at);
        }
    }
    connection_id(cx, input, &DCID_LENGTH, &DCID, known)?;
    connection_id(cx, input, &SCID_LENGTH, &SCID, known)?;

    if version == 0 {
        if input.wire_len() == 0 {
            cx.report(DiagnosticKind::MalformedField, input.range());
        }
        while input.wire_len() > 0 {
            cx.u32(input, &SUPPORTED_VERSION)?;
        }
        return Ok(());
    }
    if !known {
        let len = input.wire_len();
        return opaque(cx, input, &VERSION_SPECIFIC, len);
    }
    // Version 2 shifted the types by one.
    match if version == VERSION_1 { kind } else { kind.wrapping_sub(1) & 3 } {
        0 => {
            let len = varint(cx, input, &TOKEN_LENGTH)?;
            opaque(cx, input, &TOKEN, len)?;
        }
        3 => {
            // The token takes all the room left by the tag.
            let len = input.wire_len().saturating_sub(INTEGRITY_TAG_LEN);
            opaque(cx, input, &RETRY_TOKEN, len)?;
            raw(cx, input, &RETRY_TAG, INTEGRITY_TAG_LEN, StoredValue::Bytes)?;
            return Ok(());
        }
        _ => {}
    }
    let len = varint(cx, input, &LENGTH)?;
    opaque(cx, input, &PROTECTED, len)
}

fn connection_id(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    length: &'static FieldSpec,
    id: &'static FieldSpec,
    known_version: bool,
) -> Result<(), Stop> {
    let at = ByteRange::at(input.offset(), 1);
    let len = cx.u8(input, length)?;
    if known_version && len > MAX_CONNECTION_ID {
        let kind = DiagnosticKind::InvalidLength {
            declared: len.into(),
            min: 0,
            max: MAX_CONNECTION_ID.into(),
        };
        return Err(cx.fail(kind, at));
    }
    raw(cx, input, id, len.into(), StoredValue::Bytes).map(drop)
}

/// Variable-length integer (RFC 9000, 16), used here for lengths: a value that does not
/// fit in 32 bits saturates, which no datagram can satisfy anyway.
fn varint(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
) -> Result<u32, Stop> {
    let size = input.captured().first().map_or(1, |b| 1u32 << (b >> 6));
    let at = ByteRange::at(input.offset(), 0);
    let (bytes, range) = match cx.take(input, size) {
        Ok(taken) => taken,
        Err(stop) => {
            cx.add(spec, StoredValue::Unavailable, at);
            return Err(stop);
        }
    };
    let all = bytes.iter().fold(0u64, |value, byte| value << 8 | u64::from(*byte));
    // The two highest bits hold the size.
    let bits = len32(bytes.len()) * 8 - 2;
    let value = all & ((1u64 << bits) - 1);
    cx.add(spec, StoredValue::Unsigned(value), range);
    Ok(u32::try_from(value).unwrap_or(u32::MAX))
}

fn form_name(value: u64) -> Option<&'static str> {
    match value {
        0 => Some("Short"),
        1 => Some("Long"),
        _ => None,
    }
}

fn version_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Version Negotiation",
        1 => "QUIC v1",
        0x6B33_43CF => "QUIC v2",
        // draft-ietf-quic-transport.
        0xFF00_001B => "draft-27",
        0xFF00_001C => "draft-28",
        0xFF00_001D => "draft-29",
        0xFF00_001E => "draft-30",
        0xFF00_001F => "draft-31",
        0xFF00_0020 => "draft-32",
        0xFF00_0021 => "draft-33",
        0xFF00_0022 => "draft-34",
        // Exercises version negotiation (RFC 9000, 15).
        v if v & 0x0F0F_0F0F == 0x0A0A_0A0A => "Reserved (GREASE)",
        _ => return None,
    })
}

fn type_v1_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Initial",
        1 => "0-RTT",
        2 => "Handshake",
        3 => "Retry",
        _ => return None,
    })
}

fn type_v2_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Retry",
        1 => "Initial",
        2 => "0-RTT",
        3 => "Handshake",
        _ => return None,
    })
}
