//! IGMP, versions 1 to 3 (RFC 1112, 2236, 3376).

use crate::{
    checksum,
    support::{opaque, unsigned},
};
use octetry_core::{
    Base, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input, LayerView, Next,
    OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::{fmt, net::Ipv4Addr};

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const QUERY: u8 = 0x11;
const REPORT_V3: u8 = 0x22;
/// Shortest version 3 query. The older ones have 8 bytes.
const QUERY_V3_LEN: u32 = 12;

/// Message type.
pub static TYPE: FieldSpec = FieldSpec::new("igmp.type", "Type", HEX).with_names(type_name);
/// Longest time before an answer.
pub static MAX_RESPONSE: FieldSpec =
    FieldSpec::new("igmp.max_resp", "Max Response Time (tenths of a second)", DEC);
/// Checksum.
pub static CHECKSUM: FieldSpec = FieldSpec::new("igmp.checksum", "Checksum", HEX);
/// Result of the checksum verification.
pub static CHECKSUM_STATUS: FieldSpec =
    FieldSpec::new("igmp.checksum.status", "Checksum Status", DEC)
        .with_names(checksum::status_name);
/// Multicast group.
pub static GROUP: FieldSpec = FieldSpec::new("igmp.maddr", "Multicast Group", FieldKind::Ipv4);
/// Asks the other routers not to reset their timers.
pub static SUPPRESS: FieldSpec =
    FieldSpec::new("igmp.s", "Suppress Router Processing", FieldKind::Bool);
/// Number of losses that the exchange tolerates.
pub static ROBUSTNESS: FieldSpec = FieldSpec::new("igmp.qrv", "Robustness", DEC);
/// Interval between queries.
pub static INTERVAL: FieldSpec = FieldSpec::new("igmp.qqic", "Query Interval (seconds)", DEC);
/// Number of sources.
pub static SOURCE_COUNT: FieldSpec = FieldSpec::new("igmp.num_src", "Number of Sources", DEC);
/// Source of the group.
pub static SOURCE: FieldSpec = FieldSpec::new("igmp.saddr", "Source Address", FieldKind::Ipv4);
/// Number of records.
pub static RECORD_COUNT: FieldSpec =
    FieldSpec::new("igmp.num_grp_recs", "Number of Group Records", DEC);
/// One record of a version 3 report.
pub static RECORD: FieldSpec =
    FieldSpec::new("igmp.group_record", "Group Record", FieldKind::Group);
/// What the record says.
pub static RECORD_TYPE: FieldSpec =
    FieldSpec::new("igmp.record_type", "Record Type", DEC).with_names(record_name);
/// Length of the auxiliary data, in 32-bit words.
pub static AUXILIARY_LEN: FieldSpec =
    FieldSpec::new("igmp.aux_data_len", "Auxiliary Data Length (32-bit words)", DEC);
/// Auxiliary data, which no version defines.
pub static AUXILIARY: FieldSpec =
    FieldSpec::new("igmp.aux_data", "Auxiliary Data", FieldKind::Bytes);

/// Protocol description.
pub static IGMP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("igmp", "Internet Group Management Protocol", FieldKind::Protocol),
    short_name: "IGMP",
    fields: &[
        &TYPE,
        &MAX_RESPONSE,
        &CHECKSUM,
        &CHECKSUM_STATUS,
        &GROUP,
        &SUPPRESS,
        &ROBUSTNESS,
        &INTERVAL,
        &SOURCE_COUNT,
        &SOURCE,
        &RECORD_COUNT,
        &RECORD,
        &RECORD_TYPE,
        &AUXILIARY_LEN,
        &AUXILIARY,
    ],
};

fn type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x11 => "Membership query",
        0x12 => "Version 1 membership report",
        0x16 => "Version 2 membership report",
        0x17 => "Leave group",
        0x22 => "Version 3 membership report",
        _ => return None,
    })
}

fn record_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Only from these sources",
        2 => "From all sources except these",
        3 => "Now only from these sources",
        4 => "Now from all sources except these",
        5 => "New sources allowed",
        6 => "Old sources blocked",
        _ => return None,
    })
}

/// IGMP dissector.
pub struct Igmp;

impl Dissector for Igmp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&IGMP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let message = input;
        let kind = cx.u8(&mut input, &TYPE)?;
        let is_v3_query = kind == QUERY && message.wire_len() >= QUERY_V3_LEN;
        if kind == REPORT_V3 {
            cx.take(&mut input, 1)?;
        } else {
            let ([code], range) = cx.array(&mut input, &MAX_RESPONSE)?;
            let value = if is_v3_query { floating(code) } else { code.into() };
            cx.add(&MAX_RESPONSE, StoredValue::Unsigned(value), range);
        }
        let (raw, range) = cx.array(&mut input, &CHECKSUM)?;
        let found = (u16::from_be_bytes(raw), range);
        // Without pseudo header, but its presence says that the message is whole.
        let sum = message.whole_datagram().map(|(_, data)| checksum::sum(data));
        let status = checksum::judge(cx, found, sum);
        checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, found, status);

        if kind == REPORT_V3 {
            cx.take(&mut input, 2)?;
            for _ in 0..cx.u16(&mut input, &RECORD_COUNT)? {
                let start = input.offset();
                cx.group_from(&RECORD, StoredValue::None, start, |cx| record(cx, &mut input))?;
            }
        } else if type_name(kind.into()).is_some() {
            ipv4(cx, &mut input, &GROUP)?;
            if is_v3_query {
                let ([flags], range) = cx.array(&mut input, &ROBUSTNESS)?;
                cx.add(&SUPPRESS, StoredValue::Bool(flags & 8 != 0), range);
                cx.add(&ROBUSTNESS, StoredValue::Unsigned((flags & 7).into()), range);
                let ([code], range) = cx.array(&mut input, &INTERVAL)?;
                cx.add(&INTERVAL, StoredValue::Unsigned(floating(code)), range);
                let count = cx.u16(&mut input, &SOURCE_COUNT)?;
                sources(cx, &mut input, count)?;
            }
        }
        // Later versions may add data: the rest must be ignored, but covered by the checksum.
        Ok(if input.wire_len() == 0 { Next::Done } else { Next::Opaque(OpaqueReason::Data, input) })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(kind) = unsigned(layer.get(&TYPE)) else { return Ok(()) };
        match type_name(kind) {
            Some(name) => out.write_str(name)?,
            None => write!(out, "Type 0x{kind:02x}")?,
        }
        match (layer.get(&GROUP), unsigned(layer.get(&RECORD_COUNT))) {
            (Some(FieldValue::Ipv4(Ipv4Addr::UNSPECIFIED)), _) => out.write_str(", general"),
            (_, Some(count)) if count != 1 => write!(out, ", {count} groups"),
            (Some(FieldValue::Ipv4(group)), _) => write!(out, ", group {group}"),
            _ => Ok(()),
        }
    }
}

fn record(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    cx.u8(input, &RECORD_TYPE)?;
    let auxiliary = cx.u8(input, &AUXILIARY_LEN)?;
    let count = cx.u16(input, &SOURCE_COUNT)?;
    ipv4(cx, input, &GROUP)?;
    sources(cx, input, count)?;
    opaque(cx, input, &AUXILIARY, u32::from(auxiliary) * 4)
}

fn sources(cx: &mut DissectionContext<'_>, input: &mut Input<'_>, count: u16) -> Result<(), Stop> {
    (0..count).try_for_each(|_| ipv4(cx, input, &SOURCE))
}

fn ipv4(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    field: &'static FieldSpec,
) -> Result<(), Stop> {
    let (address, range) = cx.array::<4>(input, field)?;
    cx.add(field, StoredValue::Ipv4(address.into()), range);
    Ok(())
}

/// From 128, three bits of exponent and four of mantissa (RFC 3376 section 4.1.1).
fn floating(code: u8) -> u64 {
    let (exponent, mantissa) = (code >> 4 & 7, u64::from(code & 0xF));
    if code < 128 { code.into() } else { (mantissa | 0x10) << (exponent + 3) }
}
