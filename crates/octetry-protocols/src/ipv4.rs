//! IPv4 (RFC 791), with DSCP (RFC 2474) and ECN (RFC 3168).

use crate::{
    checksum,
    options::{Format, Options, RawOption, read},
};
use octetry_core::{
    Address, Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, PseudoHeader,
    Route, Stop, StoredValue,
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
/// Options: the raw bytes, with one child per option.
pub static OPTIONS: FieldSpec = FieldSpec::new("ip.options", "Options", FieldKind::Bytes);
/// One option; the value is its type.
pub static OPTION_TYPE: FieldSpec =
    FieldSpec::new("ip.opt.type", "Option", DEC).with_names(option_name);
/// Length of an option, type and length included.
pub static OPTION_LENGTH: FieldSpec = FieldSpec::new("ip.opt.len", "Option Length", DEC);
/// Data of an option that is not decoded further.
pub static OPTION_DATA: FieldSpec = FieldSpec::new("ip.opt.data", "Option Data", FieldKind::Bytes);
/// Position, in the option and from 1, of the next address or timestamp to use.
pub static OPTION_POINTER: FieldSpec = FieldSpec::new("ip.opt.ptr", "Pointer", DEC);
/// Address of a route or timestamp option.
pub static OPTION_ADDRESS: FieldSpec =
    FieldSpec::new("ip.opt.addr", "Route Address", FieldKind::Ipv4);
/// Hosts that had no room left to record their timestamp.
pub static OPTION_OVERFLOW: FieldSpec = FieldSpec::new("ip.opt.overflow", "Overflow", DEC);
/// Layout of the timestamp option.
pub static OPTION_FLAG: FieldSpec =
    FieldSpec::new("ip.opt.flag", "Flag", DEC).with_names(timestamp_flag_name);
/// Milliseconds since midnight UT, unless the high bit is set.
pub static OPTION_TIMESTAMP: FieldSpec = FieldSpec::new("ip.opt.time_stamp", "Timestamp", DEC);
/// Router alert value; 0 asks routers to examine the packet.
pub static OPTION_ROUTER_ALERT: FieldSpec = FieldSpec::new("ip.opt.ra", "Router Alert", DEC);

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
        &OPTION_TYPE,
        &OPTION_LENGTH,
        &OPTION_DATA,
        &OPTION_POINTER,
        &OPTION_ADDRESS,
        &OPTION_OVERFLOW,
        &OPTION_FLAG,
        &OPTION_TIMESTAMP,
        &OPTION_ROUTER_ALERT,
    ],
};

pub(crate) fn ecn_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Not-ECT",
        1 => "ECT(1)",
        2 => "ECT(0)",
        3 => "CE",
        _ => return None,
    })
}

fn option_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "End of options",
        1 => "No operation",
        7 => "Record route",
        68 => "Timestamp",
        130 => "Security",
        131 => "Loose source route",
        134 => "Commercial security",
        136 => "Stream identifier",
        137 => "Strict source route",
        148 => "Router alert",
        _ => return None,
    })
}

fn timestamp_flag_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Timestamps only",
        1 => "Addresses and timestamps",
        3 => "Prespecified addresses",
        _ => return None,
    })
}

/// Name of an IP protocol number, also used as an IPv6 next header.
pub(crate) fn protocol_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Hop-by-hop options",
        1 => "ICMP",
        2 => "IGMP",
        4 => "IPv4",
        6 => "TCP",
        17 => "UDP",
        41 => "IPv6",
        43 => "Routing header",
        44 => "Fragment header",
        47 => "GRE",
        50 => "ESP",
        51 => "AH",
        58 => "ICMPv6",
        59 => "No next header",
        60 => "Destination options",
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
            let kind = DiagnosticKind::LengthOutOfRange {
                what: "header length",
                declared: header_len,
                min: MIN_HEADER,
                max: 60,
            };
            return Err(cx.fail(kind, header_len_range));
        };
        let mut is_final_destination = true;
        if options_len > 0 {
            let (bytes, range) = cx.take(&mut input, options_len)?;
            cx.group(&OPTIONS, StoredValue::Bytes(range), range, |cx| {
                let mut options = Options::new(bytes, range, Format::Whole);
                while let Some(option) = options.next(cx) {
                    emit_option(cx, &option);
                    is_final_destination &= !is_pending_route(&option);
                }
            });
        }

        let frame_len = start.wire_len();
        let payload = if total_len == 0 {
            // Seen on captures taken before segmentation offload.
            let text = "total length is zero, using the frame length";
            cx.report(DiagnosticKind::Anomaly(text), total_len_range);
            input
        } else {
            if total_len < header_len || total_len > frame_len {
                let kind = DiagnosticKind::LengthOutOfRange {
                    what: "total length",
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
        // A wrong total length leaves the end of the datagram unknown.
        let is_delimited = total_len != 0 && total_len <= frame_len && is_final_destination;
        let addresses = PseudoHeader::V4 { src: src.into(), dst: dst.into() };
        let payload = payload.with_pseudo_header(is_delimited.then_some(addresses));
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
    let status = checksum::judge_header(cx, (found, range), header.map(checksum::sum));
    checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, (found, range), status);
}

/// True for a source route with addresses left to visit: the destination of the
/// header is then not the one that transport checksums cover.
fn is_pending_route(option: &RawOption<'_>) -> bool {
    let pointer = option.data.first().map_or(0, |&pointer| u32::from(pointer));
    matches!(option.kind, 131 | 137) && pointer <= option.range.len()
}

fn emit_option(cx: &mut DissectionContext<'_>, option: &RawOption<'_>) {
    let kind = StoredValue::Unsigned(option.kind.into());
    cx.group(&OPTION_TYPE, kind, option.range, |cx| {
        if let Some((length, range)) = option.length_field() {
            cx.add(&OPTION_LENGTH, length, range);
        }
        match option.kind {
            0 | 1 => {}
            7 | 131 | 137 => emit_route(cx, option),
            68 => emit_timestamps(cx, option),
            148 => {
                if let Some(raw) = option.exact(cx, "router alert option length") {
                    let value = StoredValue::Unsigned(u16::from_be_bytes(raw).into());
                    cx.add(&OPTION_ROUTER_ALERT, value, option.data_range());
                }
            }
            _ if option.data.is_empty() => {}
            _ => {
                let range = option.data_range();
                cx.add(&OPTION_DATA, StoredValue::Bytes(range), range);
            }
        }
    });
}

/// Record route and source routes: a pointer, then addresses.
fn emit_route(cx: &mut DissectionContext<'_>, option: &RawOption<'_>) {
    let Some((&pointer, addresses)) = option.data.split_first() else {
        let text = "route option has no pointer";
        return cx.report(DiagnosticKind::Malformed(text), option.range);
    };
    cx.add(&OPTION_POINTER, StoredValue::Unsigned(pointer.into()), option.at(0, 1));
    let (addresses, rest) = addresses.as_chunks::<4>();
    for (address, offset) in addresses.iter().zip((1..).step_by(4)) {
        cx.add(&OPTION_ADDRESS, StoredValue::Ipv4((*address).into()), option.at(offset, 4));
    }
    if !rest.is_empty() {
        let text = "route option does not hold a whole number of addresses";
        cx.report(DiagnosticKind::Malformed(text), option.range);
    }
}

/// Timestamp option: pointer, overflow count and flag, then the entries.
fn emit_timestamps(cx: &mut DissectionContext<'_>, option: &RawOption<'_>) {
    let Some([pointer, packed]) = read(option.data, 0) else {
        let text = "timestamp option is too short for its flag";
        return cx.report(DiagnosticKind::Malformed(text), option.range);
    };
    let (overflow, flag) = (packed >> 4, packed & 0x0F);
    cx.add(&OPTION_POINTER, StoredValue::Unsigned(pointer.into()), option.at(0, 1));
    cx.add(&OPTION_OVERFLOW, StoredValue::Unsigned(overflow.into()), option.at(1, 1));
    cx.add(&OPTION_FLAG, StoredValue::Unsigned(flag.into()), option.at(1, 1));
    let words = option.data.get(2..).unwrap_or_default().as_chunks::<4>().0;
    for (index, (word, offset)) in words.iter().zip((2..).step_by(4)).enumerate() {
        let range = option.at(offset, 4);
        // Every other word is an address, unless there are only timestamps.
        if flag != 0 && index % 2 == 0 {
            cx.add(&OPTION_ADDRESS, StoredValue::Ipv4((*word).into()), range);
        } else {
            let value = u32::from_be_bytes(*word);
            cx.add(&OPTION_TIMESTAMP, StoredValue::Unsigned(value.into()), range);
        }
    }
}
