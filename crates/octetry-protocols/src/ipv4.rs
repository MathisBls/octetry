//! IPv4 (RFC 791), with DSCP (RFC 2474) and ECN (RFC 3168).

use crate::checksum::{self, ChecksumStatus};
use octetry_core::{
    Address, Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Route, Stop,
    StoredValue,
};
use std::{fmt, net::Ipv4Addr};

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const MIN_HEADER: u32 = 20;

/// Version.
pub static VERSION: FieldSpec = FieldSpec::new("ip.version", "Version", DEC);
/// Header length in bytes (IHL × 4).
pub static HEADER_LENGTH: FieldSpec = FieldSpec::new("ip.hdr_len", "Header Length", DEC);
/// Differentiated services code point.
pub static DSCP: FieldSpec = FieldSpec::new("ip.dsfield.dscp", "DSCP", DEC);
/// Explicit congestion notification.
pub static ECN: FieldSpec = FieldSpec::new("ip.dsfield.ecn", "ECN", DEC).with_names(ecn_name);
/// Total length.
pub static TOTAL_LENGTH: FieldSpec = FieldSpec::new("ip.len", "Total Length", DEC);
/// Identification.
pub static IDENTIFICATION: FieldSpec = FieldSpec::new("ip.id", "Identification", HEX);
/// Flags, as the three high bits of their field.
pub static FLAGS: FieldSpec = FieldSpec::new("ip.flags", "Flags", HEX);
/// Reserved flag.
pub static FLAG_RESERVED: FieldSpec = FieldSpec::new("ip.flags.rb", "Reserved", FieldKind::Bool);
/// Don't fragment.
pub static FLAG_DF: FieldSpec = FieldSpec::new("ip.flags.df", "Don't Fragment", FieldKind::Bool);
/// More fragments.
pub static FLAG_MF: FieldSpec = FieldSpec::new("ip.flags.mf", "More Fragments", FieldKind::Bool);
/// Fragment offset in bytes (field value × 8).
pub static FRAGMENT_OFFSET: FieldSpec = FieldSpec::new("ip.frag_offset", "Fragment Offset", DEC);
/// Time to live.
pub static TTL: FieldSpec = FieldSpec::new("ip.ttl", "Time to Live", DEC);
/// Payload protocol.
pub static PROTOCOL: FieldSpec =
    FieldSpec::new("ip.proto", "Protocol", DEC).with_names(protocol_name);
/// Header checksum.
pub static CHECKSUM: FieldSpec = FieldSpec::new("ip.checksum", "Header Checksum", HEX);
/// Result of the header checksum verification.
pub static CHECKSUM_STATUS: FieldSpec =
    FieldSpec::new("ip.checksum.status", "Checksum Status", DEC).with_names(checksum::status_name);
/// Source address.
pub static SOURCE: FieldSpec =
    FieldSpec::new("ip.src", "Source Address", FieldKind::Ipv4).with_aliases(&["ip.addr"]);
/// Destination address.
pub static DESTINATION: FieldSpec =
    FieldSpec::new("ip.dst", "Destination Address", FieldKind::Ipv4).with_aliases(&["ip.addr"]);
/// Options, not decoded.
pub static OPTIONS: FieldSpec = FieldSpec::new("ip.options", "Options", FieldKind::Bytes);

/// Protocol description.
pub static IPV4: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ip", "Internet Protocol Version 4", FieldKind::Protocol),
    short_name: "IPv4",
    fields: &[
        &VERSION,
        &HEADER_LENGTH,
        &DSCP,
        &ECN,
        &TOTAL_LENGTH,
        &IDENTIFICATION,
        &FLAGS,
        &FLAG_RESERVED,
        &FLAG_DF,
        &FLAG_MF,
        &FRAGMENT_OFFSET,
        &TTL,
        &PROTOCOL,
        &CHECKSUM,
        &CHECKSUM_STATUS,
        &SOURCE,
        &DESTINATION,
        &OPTIONS,
    ],
};

fn ecn_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Not-ECT",
        1 => "ECT(1)",
        2 => "ECT(0)",
        3 => "CE",
        _ => return None,
    })
}

fn protocol_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        89 => "OSPF",
        132 => "SCTP",
        _ => return None,
    })
}

/// IPv4 dissector.
pub struct Ipv4;

impl Dissector for Ipv4 {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&IPV4)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let start = input;
        let ([first], range) = cx.array(&mut input, &VERSION)?;
        let version = first >> 4;
        let header_len = u32::from(first & 0x0F) * 4;
        cx.add(&VERSION, StoredValue::Unsigned(version.into()), range);
        if version != 4 {
            return Err(cx.fail(DiagnosticKind::InvalidVersion { found: version }, range));
        }
        cx.add(&HEADER_LENGTH, StoredValue::Unsigned(header_len.into()), range);
        let header_len_range = range;

        let ([ds], range) = cx.array(&mut input, &DSCP)?;
        cx.add(&DSCP, StoredValue::Unsigned((ds >> 2).into()), range);
        cx.add(&ECN, StoredValue::Unsigned((ds & 0b11).into()), range);

        let total_len_range = ByteRange::at(input.offset(), 2);
        let total_len = u32::from(cx.u16(&mut input, &TOTAL_LENGTH)?);
        cx.u16(&mut input, &IDENTIFICATION)?;
        let (fragment_offset, more_fragments) = flags_and_offset(&mut input, cx)?;
        cx.u8(&mut input, &TTL)?;
        let protocol = cx.u8(&mut input, &PROTOCOL)?;

        let (raw, range) = cx.array(&mut input, &CHECKSUM)?;
        verify_checksum(cx, start, header_len, (u16::from_be_bytes(raw), range));

        let (src, range) = cx.array::<4>(&mut input, &SOURCE)?;
        cx.add(&SOURCE, StoredValue::Ipv4(src.into()), range);
        let (dst, range) = cx.array::<4>(&mut input, &DESTINATION)?;
        cx.add(&DESTINATION, StoredValue::Ipv4(dst.into()), range);
        cx.set_addresses(Address::Ipv4(Ipv4Addr::from(src)), Address::Ipv4(Ipv4Addr::from(dst)));

        // The fixed part is decoded even when IHL is wrong; what follows it is unknown.
        let Some(options_len) = header_len.checked_sub(MIN_HEADER) else {
            let kind =
                DiagnosticKind::InvalidLength { declared: header_len, min: MIN_HEADER, max: 60 };
            return Err(cx.fail(kind, header_len_range));
        };
        if options_len > 0 {
            let (_, range) = cx.take(&mut input, options_len)?;
            cx.add(&OPTIONS, StoredValue::Bytes(range), range);
        }

        let frame_len = start.wire_len();
        let payload = if total_len == 0 {
            // Seen on captures taken before segmentation offload.
            let text = "total length is zero, using the frame length";
            cx.report(DiagnosticKind::Anomaly(text), total_len_range);
            input
        } else {
            if total_len < header_len || total_len > frame_len {
                let kind = DiagnosticKind::InvalidLength {
                    declared: total_len,
                    min: header_len,
                    max: frame_len,
                };
                cx.report(kind, total_len_range);
            }
            // Too short: nothing can be attributed to the payload.
            input.truncate(total_len.saturating_sub(header_len))
        };

        if fragment_offset > 0 {
            return Ok(Next::Opaque(OpaqueReason::Fragment, payload));
        }
        if total_len != 0 && total_len < header_len {
            return Ok(Next::Done);
        }
        let payload = if more_fragments { payload.first_fragment() } else { payload };
        Ok(Next::Protocol(Route::IpProtocol(protocol), payload))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let number = |field| match layer.get(field) {
            Some(FieldValue::Unsigned(value)) => Some(value),
            _ => None,
        };
        let Some(protocol) = number(&PROTOCOL) else { return Ok(()) };
        match protocol_name(protocol) {
            Some(name) => write!(out, "{name} ({protocol})")?,
            None => write!(out, "IP protocol {protocol}")?,
        }
        if let (Some(offset @ 1..), Some(id)) = (number(&FRAGMENT_OFFSET), number(&IDENTIFICATION))
        {
            write!(out, " fragment, offset {offset}, id 0x{id:04x}")?;
        }
        Ok(())
    }
}

/// Returns the fragment offset in bytes and the "more fragments" flag.
fn flags_and_offset(
    input: &mut Input<'_>,
    cx: &mut DissectionContext<'_>,
) -> Result<(u32, bool), Stop> {
    let (raw, range) = cx.array(input, &FLAGS)?;
    let word = u16::from_be_bytes(raw);
    let flags_range = ByteRange::at(range.start(), 1);
    let [reserved, df, mf] = [0x8000, 0x4000, 0x2000].map(|mask| word & mask != 0);
    cx.group(&FLAGS, StoredValue::Unsigned((word >> 13).into()), flags_range, |cx| {
        cx.add(&FLAG_RESERVED, StoredValue::Bool(reserved), flags_range);
        cx.add(&FLAG_DF, StoredValue::Bool(df), flags_range);
        cx.add(&FLAG_MF, StoredValue::Bool(mf), flags_range);
    });
    if reserved {
        cx.report(DiagnosticKind::Anomaly("reserved IPv4 flag is set"), flags_range);
    }
    let offset = u32::from(word & 0x1FFF) * 8;
    cx.add(&FRAGMENT_OFFSET, StoredValue::Unsigned(offset.into()), range);
    Ok((offset, mf))
}

/// Verifies the checksum only when the whole header is available.
fn verify_checksum(
    cx: &mut DissectionContext<'_>,
    start: Input<'_>,
    header_len: u32,
    (found, range): (u16, ByteRange),
) {
    let header = usize::try_from(header_len)
        .ok()
        .filter(|_| header_len >= MIN_HEADER && header_len <= start.wire_len())
        .and_then(|len| start.captured().get(..len));
    let status = match header.map(checksum::internet) {
        None => ChecksumStatus::Unverified,
        Some(0) => ChecksumStatus::Valid,
        Some(residue) => {
            // Removes the contribution of the stored value from the sum.
            let sum = u32::from(!residue) + u32::from(!found);
            let folded = (sum & 0xFFFF) + (sum >> 16);
            let computed = !u16::try_from(folded).unwrap_or(u16::MAX);
            cx.report(DiagnosticKind::InvalidChecksum { found, computed }, range);
            ChecksumStatus::Invalid
        }
    };
    checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, (found, range), status);
}
