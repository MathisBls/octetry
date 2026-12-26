//! ICMPv6 (RFC 4443), with neighbor discovery (RFC 4861) and DNS options (RFC 8106).

use crate::{
    checksum,
    icmp::{type_and_code, write_type},
    options::read,
    quoted::{self, QuotedFields, quoted_fields},
};
use octetry_core::{
    Address, Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const BOOL: FieldKind = FieldKind::Bool;
const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const IPV6: FieldKind = FieldKind::Ipv6;
const IP_PROTOCOL: u8 = 58;

/// Message type.
pub static TYPE: FieldSpec = FieldSpec::new("icmpv6.type", "Type", DEC).with_names(type_name);
/// Code, whose meaning depends on the type.
pub static CODE: FieldSpec = FieldSpec::new("icmpv6.code", "Code", DEC);
/// Meaning of the type and code together, present when it is known.
pub static REASON: FieldSpec =
    FieldSpec::new("icmpv6.reason", "Reason", HEX).with_names(reason_name);
/// Checksum, which covers the addresses.
pub static CHECKSUM: FieldSpec = FieldSpec::new("icmpv6.checksum", "Checksum", HEX);
/// What is known about the checksum.
pub static CHECKSUM_STATUS: FieldSpec =
    FieldSpec::new("icmpv6.checksum.status", "Checksum Status", DEC)
        .with_names(checksum::status_name);
/// Identifier of an echo, usually one per program.
pub static IDENTIFIER: FieldSpec = FieldSpec::new("icmpv6.echo.identifier", "Identifier", HEX);
/// Sequence number of an echo.
pub static SEQUENCE: FieldSpec =
    FieldSpec::new("icmpv6.echo.sequence_number", "Sequence Number", DEC);
/// MTU of the link that the packet did not fit.
pub static MTU: FieldSpec = FieldSpec::new("icmpv6.mtu", "MTU", DEC);
/// Position of the problem in the original packet.
pub static POINTER: FieldSpec = FieldSpec::new("icmpv6.pointer", "Pointer", DEC);
/// Packet that caused the error or the redirect.
pub static ORIGINAL: QuotedFields = quoted_fields!("icmpv6", FieldKind::Ipv6);

/// Hop limit that hosts should use; 0 leaves it unspecified.
pub static RA_HOP_LIMIT: FieldSpec =
    FieldSpec::new("icmpv6.nd.ra.cur_hop_limit", "Hop Limit for Hosts", DEC);
/// Addresses are available through DHCPv6.
pub static RA_MANAGED: FieldSpec = FieldSpec::new("icmpv6.nd.ra.flag.m", "Managed Addresses", BOOL);
/// Other configuration is available through DHCPv6.
pub static RA_OTHER: FieldSpec = FieldSpec::new("icmpv6.nd.ra.flag.o", "Other Configuration", BOOL);
/// Seconds during which the router is a default router; 0 if it is not one.
pub static RA_LIFETIME: FieldSpec =
    FieldSpec::new("icmpv6.nd.ra.router_lifetime", "Router Lifetime", DEC);
/// Milliseconds during which a neighbor is deemed reachable.
pub static RA_REACHABLE: FieldSpec =
    FieldSpec::new("icmpv6.nd.ra.reachable_time", "Reachable Time", DEC);
/// Milliseconds between solicitations.
pub static RA_RETRANSMIT: FieldSpec =
    FieldSpec::new("icmpv6.nd.ra.retrans_timer", "Retransmission Timer", DEC);
/// Address being resolved by a solicitation.
pub static NS_TARGET: FieldSpec =
    FieldSpec::new("icmpv6.nd.ns.target_address", "Target Address", IPV6);
/// The sender is a router.
pub static NA_ROUTER: FieldSpec = FieldSpec::new("icmpv6.nd.na.flag.r", "Router", BOOL);
/// Answer to a solicitation.
pub static NA_SOLICITED: FieldSpec = FieldSpec::new("icmpv6.nd.na.flag.s", "Solicited", BOOL);
/// The link address replaces the one already known.
pub static NA_OVERRIDE: FieldSpec = FieldSpec::new("icmpv6.nd.na.flag.o", "Override", BOOL);
/// Address being advertised.
pub static NA_TARGET: FieldSpec =
    FieldSpec::new("icmpv6.nd.na.target_address", "Target Address", IPV6);
/// Better first hop.
pub static REDIRECT_TARGET: FieldSpec =
    FieldSpec::new("icmpv6.rd.na.target_address", "Target Address", IPV6);
/// Destination being redirected.
pub static REDIRECT_DESTINATION: FieldSpec =
    FieldSpec::new("icmpv6.rd.na.destination_address", "Destination Address", IPV6);

/// One neighbor discovery option; the value is its type.
pub static OPTION: FieldSpec =
    FieldSpec::new("icmpv6.opt.type", "Option", DEC).with_names(option_name);
/// Length of an option in bytes (field value × 8).
pub static OPTION_LENGTH: FieldSpec = FieldSpec::new("icmpv6.opt.length_oct", "Option Length", DEC);
/// Data of an option that is not decoded further.
pub static OPTION_DATA: FieldSpec =
    FieldSpec::new("icmpv6.opt.data", "Option Data", FieldKind::Bytes);
/// Link address, when it is a MAC address.
pub static OPTION_MAC: FieldSpec =
    FieldSpec::new("icmpv6.opt.linkaddr", "Link Address", FieldKind::Mac);
/// Length of the prefix, in bits.
pub static PREFIX_LENGTH: FieldSpec =
    FieldSpec::new("icmpv6.opt.prefix.length", "Prefix Length", DEC);
/// Addresses of the prefix are on this link.
pub static PREFIX_ON_LINK: FieldSpec = FieldSpec::new("icmpv6.opt.prefix.flag.l", "On-Link", BOOL);
/// Hosts may build their address from the prefix.
pub static PREFIX_AUTONOMOUS: FieldSpec =
    FieldSpec::new("icmpv6.opt.prefix.flag.a", "Autonomous Configuration", BOOL);
/// Seconds during which the prefix is valid.
pub static PREFIX_VALID: FieldSpec =
    FieldSpec::new("icmpv6.opt.prefix.valid_lifetime", "Valid Lifetime", DEC);
/// Seconds during which addresses of the prefix are preferred.
pub static PREFIX_PREFERRED: FieldSpec =
    FieldSpec::new("icmpv6.opt.prefix.preferred_lifetime", "Preferred Lifetime", DEC);
/// Prefix.
pub static PREFIX: FieldSpec = FieldSpec::new("icmpv6.opt.prefix", "Prefix", IPV6);
/// MTU that hosts should use on this link.
pub static OPTION_MTU: FieldSpec = FieldSpec::new("icmpv6.opt.mtu", "Link MTU", DEC);
/// Seconds during which the DNS servers may be used.
pub static DNS_LIFETIME: FieldSpec =
    FieldSpec::new("icmpv6.opt.rdnss.lifetime", "DNS Server Lifetime", DEC);
/// Address of a DNS server.
pub static DNS_SERVER: FieldSpec = FieldSpec::new("icmpv6.opt.rdnss", "DNS Server", IPV6);

/// Protocol description.
pub static ICMPV6: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("icmpv6", "Internet Control Message Protocol v6", FieldKind::Protocol),
    short_name: "ICMPv6",
    fields: &[
        &TYPE,
        &CODE,
        &REASON,
        &CHECKSUM,
        &CHECKSUM_STATUS,
        &IDENTIFIER,
        &SEQUENCE,
        &MTU,
        &POINTER,
        &ORIGINAL.packet,
        &ORIGINAL.protocol,
        &ORIGINAL.source,
        &ORIGINAL.destination,
        &ORIGINAL.source_port,
        &ORIGINAL.destination_port,
        &RA_HOP_LIMIT,
        &RA_MANAGED,
        &RA_OTHER,
        &RA_LIFETIME,
        &RA_REACHABLE,
        &RA_RETRANSMIT,
        &NS_TARGET,
        &NA_ROUTER,
        &NA_SOLICITED,
        &NA_OVERRIDE,
        &NA_TARGET,
        &REDIRECT_TARGET,
        &REDIRECT_DESTINATION,
        &OPTION,
        &OPTION_LENGTH,
        &OPTION_DATA,
        &OPTION_MAC,
        &PREFIX_LENGTH,
        &PREFIX_ON_LINK,
        &PREFIX_AUTONOMOUS,
        &PREFIX_VALID,
        &PREFIX_PREFERRED,
        &PREFIX,
        &OPTION_MTU,
        &DNS_LIFETIME,
        &DNS_SERVER,
    ],
};

fn type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Destination unreachable",
        2 => "Packet too big",
        3 => "Time exceeded",
        4 => "Parameter problem",
        128 => "Echo request",
        129 => "Echo reply",
        130 => "Multicast listener query",
        131 => "Multicast listener report",
        132 => "Multicast listener done",
        133 => "Router solicitation",
        134 => "Router advertisement",
        135 => "Neighbor solicitation",
        136 => "Neighbor advertisement",
        137 => "Redirect",
        143 => "Multicast listener report v2",
        _ => return None,
    })
}

/// `value` is the type followed by the code, as in the first two bytes.
fn reason_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x0100 => "no route",
        0x0101 => "administratively prohibited",
        0x0102 => "beyond the scope of the source address",
        0x0103 => "address unreachable",
        0x0104 => "port unreachable",
        0x0105 => "source address refused by policy",
        0x0106 => "route rejected",
        0x0300 => "hop limit exceeded in transit",
        0x0301 => "fragment reassembly timed out",
        0x0400 => "erroneous header field",
        0x0401 => "unknown next header",
        0x0402 => "unknown option",
        _ => return None,
    })
}

fn option_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Source link address",
        2 => "Target link address",
        3 => "Prefix information",
        4 => "Redirected header",
        5 => "MTU",
        14 => "Nonce",
        24 => "Route information",
        25 => "Recursive DNS server",
        31 => "DNS search list",
        _ => return None,
    })
}

/// ICMPv6 dissector.
pub struct Icmpv6;

impl Dissector for Icmpv6 {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&ICMPV6)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let message = input;
        let (kind, _) = type_and_code(cx, &mut input, (&TYPE, &CODE, &REASON), reason_name)?;
        let (raw, range) = cx.array(&mut input, &CHECKSUM)?;
        let found = (u16::from_be_bytes(raw), range);
        let sum = checksum::transport_sum(message, IP_PROTOCOL, message.wire_len());
        let status = checksum::judge_transport(cx, found, sum);
        checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, found, status);
        match kind {
            1..=4 => {
                match kind {
                    2 => drop(cx.u32(&mut input, &MTU)?),
                    4 => drop(cx.u32(&mut input, &POINTER)?),
                    _ => drop(cx.take(&mut input, 4)?),
                }
                quoted::emit(cx, &ORIGINAL, input.captured(), input.offset());
                return Ok(Next::Done);
            }
            128 | 129 => {
                cx.u16(&mut input, &IDENTIFIER)?;
                cx.u16(&mut input, &SEQUENCE)?;
                return Ok(Next::Opaque(OpaqueReason::Data, input));
            }
            133 => drop(cx.take(&mut input, 4)?),
            134 => router_advertisement(cx, &mut input)?,
            135 => {
                cx.take(&mut input, 4)?;
                address(cx, &mut input, &NS_TARGET)?;
            }
            136 => {
                flags(
                    cx,
                    &mut input,
                    &[(&NA_ROUTER, 0x80), (&NA_SOLICITED, 0x40), (&NA_OVERRIDE, 0x20)],
                )?;
                cx.take(&mut input, 3)?;
                address(cx, &mut input, &NA_TARGET)?;
            }
            137 => {
                cx.take(&mut input, 4)?;
                address(cx, &mut input, &REDIRECT_TARGET)?;
                address(cx, &mut input, &REDIRECT_DESTINATION)?;
            }
            _ => return Ok(Next::Opaque(OpaqueReason::Data, input)),
        }
        while input.wire_len() > 0 {
            option(cx, &mut input)?;
        }
        Ok(Next::Done)
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        write_type(layer, (&TYPE, &CODE, &REASON), type_name, reason_name, out)?;
        let get = |field| layer.get(field);
        if let (Some(FieldValue::Unsigned(id)), Some(FieldValue::Unsigned(seq))) =
            (get(&IDENTIFIER), get(&SEQUENCE))
        {
            write!(out, " id=0x{id:04x} seq={seq}")?;
        }
        if let Some(FieldValue::Unsigned(mtu)) = get(&MTU) {
            write!(out, ", MTU {mtu}")?;
        }
        if let Some(FieldValue::Ipv6(target)) = get(&NS_TARGET) {
            write!(out, ": who has {target}?")?;
        }
        if let Some(FieldValue::Ipv6(target)) = get(&NA_TARGET) {
            write!(out, ": {target}")?;
            if let Some(FieldValue::Mac(mac)) = get(&OPTION_MAC) {
                write!(out, " is at {}", Address::Mac(mac))?;
            }
        }
        if let (Some(FieldValue::Ipv6(prefix)), Some(FieldValue::Unsigned(length))) =
            (get(&PREFIX), get(&PREFIX_LENGTH))
        {
            write!(out, ", prefix {prefix}/{length}")?;
        }
        if let (Some(FieldValue::Ipv6(target)), Some(FieldValue::Ipv6(destination))) =
            (get(&REDIRECT_TARGET), get(&REDIRECT_DESTINATION))
        {
            // The quoted packet would only repeat the destination.
            return write!(out, ": use {target} for {destination}");
        }
        quoted::write_info(layer, &ORIGINAL, out)
    }
}

fn address(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    field: &'static FieldSpec,
) -> Result<(), Stop> {
    let (raw, range) = cx.array::<16>(input, field)?;
    cx.add(field, StoredValue::Ipv6(raw.into()), range);
    Ok(())
}

/// Reads one byte of flags, given as fields and masks.
fn flags(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    flags: &[(&'static FieldSpec, u8)],
) -> Result<(), Stop> {
    let (bytes, range) = cx.take(input, 1)?;
    let byte = bytes.first().copied().unwrap_or(0);
    for (field, mask) in flags {
        cx.add(field, StoredValue::Bool(byte & mask != 0), range);
    }
    Ok(())
}

fn router_advertisement(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    cx.u8(input, &RA_HOP_LIMIT)?;
    flags(cx, input, &[(&RA_MANAGED, 0x80), (&RA_OTHER, 0x40)])?;
    cx.u16(input, &RA_LIFETIME)?;
    cx.u32(input, &RA_REACHABLE)?;
    cx.u32(input, &RA_RETRANSMIT)?;
    Ok(())
}

/// Decodes one neighbor discovery option. It consumes 8 bytes at least, or stops.
fn option(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    let ([kind, units], header) = cx.array(input, &OPTION)?;
    let length = u32::from(units) * 8;
    if length == 0 {
        // RFC 4861 section 4.6: such a packet must be discarded.
        let text = "neighbor discovery option has a length of zero";
        return Err(cx.fail(DiagnosticKind::Malformed(text), header));
    }
    let (data, at) = cx.take(input, length - 2)?;
    let range = ByteRange::at(header.start(), length);
    cx.group(&OPTION, StoredValue::Unsigned(kind.into()), range, |cx| {
        let length_at = ByteRange::at(header.start().saturating_add(1), 1);
        cx.add(&OPTION_LENGTH, StoredValue::Unsigned(length.into()), length_at);
        if option_data(cx, kind, data, at.start()).is_none() {
            cx.add(&OPTION_DATA, StoredValue::Bytes(at), at);
        }
    });
    Ok(())
}

/// Decodes the data of the options that are known; `None` leaves them as bytes.
/// `base` is the position of `data` in the packet.
fn option_data(cx: &mut DissectionContext<'_>, kind: u8, data: &[u8], base: u32) -> Option<()> {
    let at = |offset: u32, len| ByteRange::at(base.saturating_add(offset), len);
    let number = |raw| StoredValue::Unsigned(u32::from_be_bytes(raw).into());
    match kind {
        // A longer link address is not a MAC address.
        1 | 2 => cx.add(&OPTION_MAC, StoredValue::Mac(data.try_into().ok()?), at(0, 6)),
        3 => {
            let fixed: &[u8; 30] = data.try_into().ok()?;
            let [length, flags] = read(fixed, 0)?;
            cx.add(&PREFIX_LENGTH, StoredValue::Unsigned(length.into()), at(0, 1));
            if length > 128 {
                let text = "prefix length is above 128 bits";
                cx.report(DiagnosticKind::Malformed(text), at(0, 1));
            }
            cx.add(&PREFIX_ON_LINK, StoredValue::Bool(flags & 0x80 != 0), at(1, 1));
            cx.add(&PREFIX_AUTONOMOUS, StoredValue::Bool(flags & 0x40 != 0), at(1, 1));
            cx.add(&PREFIX_VALID, number(read(fixed, 2)?), at(2, 4));
            cx.add(&PREFIX_PREFERRED, number(read(fixed, 6)?), at(6, 4));
            cx.add(&PREFIX, StoredValue::Ipv6(read::<16>(fixed, 14)?.into()), at(14, 16));
        }
        // Six reserved bytes come first.
        4 => quoted::emit(cx, &ORIGINAL, data.get(6..)?, base.saturating_add(6)),
        5 => cx.add(&OPTION_MTU, number(read(data, 2)?), at(2, 4)),
        25 => {
            cx.add(&DNS_LIFETIME, number(read(data, 2)?), at(2, 4));
            let servers = data.get(6..)?.as_chunks::<16>().0;
            for (server, offset) in servers.iter().zip((6..).step_by(16)) {
                cx.add(&DNS_SERVER, StoredValue::Ipv6((*server).into()), at(offset, 16));
            }
        }
        _ => return None,
    }
    Some(())
}
