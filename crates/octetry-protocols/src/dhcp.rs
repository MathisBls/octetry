//! DHCP for IPv4 (RFC 2131, 2132), and the BOOTP format it extends (RFC 951).

use crate::support::{len32, opaque, raw, unsigned, within, write_name};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const MAGIC_COOKIE: u32 = 0x6382_5363;
const PAD: u8 = 0;
const END: u8 = 255;

/// Message operation.
pub static OPERATION: FieldSpec =
    FieldSpec::new("dhcp.type", "Operation", DEC).with_names(operation_name);
/// Hardware type (ARP registry).
pub static HARDWARE_TYPE: FieldSpec = FieldSpec::new("dhcp.hw.type", "Hardware Type", DEC);
/// Hardware address length.
pub static HARDWARE_LENGTH: FieldSpec =
    FieldSpec::new("dhcp.hw.len", "Hardware Address Length", DEC);
/// Relay hops.
pub static HOPS: FieldSpec = FieldSpec::new("dhcp.hops", "Hops", DEC);
/// Transaction identifier.
pub static TRANSACTION_ID: FieldSpec = FieldSpec::new("dhcp.id", "Transaction ID", HEX);
/// Seconds since the client started.
pub static SECONDS: FieldSpec = FieldSpec::new("dhcp.secs", "Seconds Elapsed", DEC);
/// Flags.
pub static FLAGS: FieldSpec = FieldSpec::new("dhcp.flags", "Flags", HEX);
/// The client wants broadcast replies.
pub static FLAG_BROADCAST: FieldSpec =
    FieldSpec::new("dhcp.flags.bc", "Broadcast", FieldKind::Bool);
/// Address the client already has.
pub static CLIENT_ADDRESS: FieldSpec =
    FieldSpec::new("dhcp.ip.client", "Client Address", FieldKind::Ipv4);
/// Address offered to the client.
pub static YOUR_ADDRESS: FieldSpec =
    FieldSpec::new("dhcp.ip.your", "Your Address", FieldKind::Ipv4);
/// Next server in the boot process.
pub static SERVER_ADDRESS: FieldSpec =
    FieldSpec::new("dhcp.ip.server", "Next Server Address", FieldKind::Ipv4);
/// Relay agent.
pub static RELAY_ADDRESS: FieldSpec =
    FieldSpec::new("dhcp.ip.relay", "Relay Agent Address", FieldKind::Ipv4);
/// Client address on Ethernet.
pub static CLIENT_MAC: FieldSpec =
    FieldSpec::new("dhcp.hw.mac_addr", "Client MAC Address", FieldKind::Mac);
/// Client address on other links.
pub static CLIENT_HARDWARE: FieldSpec =
    FieldSpec::new("dhcp.hw.addr", "Client Hardware Address", FieldKind::Bytes);
/// Server host name.
pub static SERVER_NAME: FieldSpec = FieldSpec::new("dhcp.server", "Server Name", FieldKind::Text);
/// Boot file name.
pub static BOOT_FILE: FieldSpec = FieldSpec::new("dhcp.file", "Boot File", FieldKind::Text);
/// Marks the start of the options.
pub static COOKIE: FieldSpec = FieldSpec::new("dhcp.cookie", "Magic Cookie", HEX);
/// One option.
pub static OPTION: FieldSpec = FieldSpec::new("dhcp.option", "Option", FieldKind::Group);
/// Option code.
pub static OPTION_CODE: FieldSpec =
    FieldSpec::new("dhcp.option.type", "Code", DEC).with_names(option_name);
/// Option length.
pub static OPTION_LENGTH: FieldSpec = FieldSpec::new("dhcp.option.length", "Length", DEC);
/// Option data that is not decoded.
pub static OPTION_VALUE: FieldSpec = FieldSpec::new("dhcp.option.value", "Value", FieldKind::Bytes);
/// Message type.
pub static MESSAGE_TYPE: FieldSpec =
    FieldSpec::new("dhcp.option.dhcp", "Message Type", DEC).with_names(message_name);
/// Subnet mask.
pub static SUBNET_MASK: FieldSpec =
    FieldSpec::new("dhcp.option.subnet_mask", "Subnet Mask", FieldKind::Ipv4);
/// Router.
pub static ROUTER: FieldSpec = FieldSpec::new("dhcp.option.router", "Router", FieldKind::Ipv4);
/// Name server.
pub static NAME_SERVER: FieldSpec =
    FieldSpec::new("dhcp.option.domain_name_server", "Name Server", FieldKind::Ipv4);
/// Client host name.
pub static HOST_NAME: FieldSpec =
    FieldSpec::new("dhcp.option.hostname", "Host Name", FieldKind::Text);
/// Domain name.
pub static DOMAIN_NAME: FieldSpec =
    FieldSpec::new("dhcp.option.domain_name", "Domain Name", FieldKind::Text);
/// Address the client asks for.
pub static REQUESTED_ADDRESS: FieldSpec =
    FieldSpec::new("dhcp.option.requested_ip_address", "Requested Address", FieldKind::Ipv4);
/// Server the message comes from or goes to.
pub static SERVER_ID: FieldSpec =
    FieldSpec::new("dhcp.option.dhcp_server_id", "Server Identifier", FieldKind::Ipv4);
/// Lease time, in seconds.
pub static LEASE_TIME: FieldSpec =
    FieldSpec::new("dhcp.option.ip_address_lease_time", "Lease Time", DEC);
/// Renewal time, in seconds.
pub static RENEWAL_TIME: FieldSpec =
    FieldSpec::new("dhcp.option.renewal_time_value", "Renewal Time", DEC);
/// Rebinding time, in seconds.
pub static REBINDING_TIME: FieldSpec =
    FieldSpec::new("dhcp.option.rebinding_time_value", "Rebinding Time", DEC);
/// One option the client asks for.
pub static REQUEST_ITEM: FieldSpec =
    FieldSpec::new("dhcp.option.request_list_item", "Requested Option", DEC)
        .with_names(option_name);
/// Bytes after the end option, or between options.
pub static PADDING: FieldSpec = FieldSpec::new("dhcp.option.padding", "Padding", FieldKind::Bytes);

/// Protocol description.
pub static DHCP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("dhcp", "Dynamic Host Configuration Protocol", FieldKind::Protocol),
    short_name: "DHCP",
    fields: &[
        &OPERATION,
        &HARDWARE_TYPE,
        &HARDWARE_LENGTH,
        &HOPS,
        &TRANSACTION_ID,
        &SECONDS,
        &FLAGS,
        &FLAG_BROADCAST,
        &CLIENT_ADDRESS,
        &YOUR_ADDRESS,
        &SERVER_ADDRESS,
        &RELAY_ADDRESS,
        &CLIENT_MAC,
        &CLIENT_HARDWARE,
        &SERVER_NAME,
        &BOOT_FILE,
        &COOKIE,
        &OPTION,
        &OPTION_CODE,
        &OPTION_LENGTH,
        &OPTION_VALUE,
        &MESSAGE_TYPE,
        &SUBNET_MASK,
        &ROUTER,
        &NAME_SERVER,
        &HOST_NAME,
        &DOMAIN_NAME,
        &REQUESTED_ADDRESS,
        &SERVER_ID,
        &LEASE_TIME,
        &RENEWAL_TIME,
        &REBINDING_TIME,
        &REQUEST_ITEM,
        &PADDING,
    ],
};

/// DHCP dissector.
pub struct Dhcp;

impl Dissector for Dhcp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&DHCP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let input = &mut input;
        cx.u8(input, &OPERATION)?;
        let hardware = cx.u8(input, &HARDWARE_TYPE)?;
        let hardware_len = cx.u8(input, &HARDWARE_LENGTH)?;
        cx.u8(input, &HOPS)?;
        cx.u32(input, &TRANSACTION_ID)?;
        cx.u16(input, &SECONDS)?;
        let (raw, range) = cx.array(input, &FLAGS)?;
        let flags = u16::from_be_bytes(raw);
        cx.group(&FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
            let at = ByteRange::at(range.start(), 1);
            cx.add(&FLAG_BROADCAST, StoredValue::Bool(flags & 0x8000 != 0), at);
        });
        for spec in [&CLIENT_ADDRESS, &YOUR_ADDRESS, &SERVER_ADDRESS, &RELAY_ADDRESS] {
            address(cx, input, spec)?;
        }
        hardware_address(cx, input, hardware, hardware_len)?;
        padded_text(cx, input, &SERVER_NAME, 64)?;
        padded_text(cx, input, &BOOT_FILE, 128)?;

        let at = input.range();
        let cookie = cx.u32(input, &COOKIE)?;
        if cookie != MAGIC_COOKIE {
            let at = ByteRange::at(at.start(), 4);
            cx.report(DiagnosticKind::Anomaly("no DHCP magic cookie: plain BOOTP"), at);
            return Ok(Next::Opaque(OpaqueReason::Data, *input));
        }
        options(cx, input)?;
        Ok(Next::Done)
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        if let Some(kind) = unsigned(layer.get(&MESSAGE_TYPE)) {
            out.write_str("DHCP ")?;
            return write_name(out, &MESSAGE_TYPE, kind);
        }
        match unsigned(layer.get(&OPERATION)) {
            Some(operation) => {
                out.write_str("BOOTP ")?;
                write_name(out, &OPERATION, operation)
            }
            None => Ok(()),
        }
    }
}

fn address(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
) -> Result<(), Stop> {
    let (raw, range) = cx.array::<4>(input, spec)?;
    cx.add(spec, StoredValue::Ipv4(raw.into()), range);
    Ok(())
}

/// The field always takes 16 bytes; `len` of them are used.
fn hardware_address(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    kind: u8,
    len: u8,
) -> Result<(), Stop> {
    let (raw, range) = cx.array::<16>(input, &CLIENT_HARDWARE)?;
    if len > 16 {
        let kind = DiagnosticKind::InvalidLength { declared: len.into(), min: 0, max: 16 };
        cx.report(kind, range);
    }
    let used = ByteRange::at(range.start(), u32::from(len).min(16));
    match raw {
        [a, b, c, d, e, f, ..] if kind == 1 && len == 6 => {
            cx.add(&CLIENT_MAC, StoredValue::Mac([a, b, c, d, e, f]), used);
        }
        _ => cx.add(&CLIENT_HARDWARE, StoredValue::Bytes(used), used),
    }
    Ok(())
}

/// Text ended by a zero in a field of fixed size. The range covers the text only.
fn padded_text(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
    len: u32,
) -> Result<(), Stop> {
    let at = ByteRange::at(input.offset(), 0);
    match cx.take(input, len) {
        Ok((bytes, range)) => {
            let used = bytes.iter().take_while(|b| **b != 0).count();
            let text = ByteRange::at(range.start(), len32(used));
            cx.add(spec, StoredValue::Text(text), text);
            Ok(())
        }
        Err(stop) => {
            cx.add(spec, StoredValue::Unavailable, at);
            Err(stop)
        }
    }
}

fn options(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    while input.wire_len() > 0 {
        if input.captured().first() == Some(&PAD) {
            let zeros = input.captured().iter().take_while(|b| **b == PAD).count();
            raw(cx, input, &PADDING, len32(zeros), StoredValue::Bytes)?;
            continue;
        }
        let code = cx.group_from(&OPTION, StoredValue::None, input.offset(), |cx| {
            let code = cx.u8(input, &OPTION_CODE)?;
            if code != END {
                let len = cx.u8(input, &OPTION_LENGTH)?;
                within(cx, input, len.into(), |cx, value| option_value(cx, value, code, len))?;
            }
            Ok(code)
        })?;
        if code == END {
            let rest = input.wire_len();
            return if rest > 0 { opaque(cx, input, &PADDING, rest) } else { Ok(()) };
        }
    }
    cx.report(DiagnosticKind::Anomaly("DHCP options without an end marker"), input.range());
    Ok(())
}

fn option_value(
    cx: &mut DissectionContext<'_>,
    value: &mut Input<'_>,
    code: u8,
    len: u8,
) -> Result<(), Stop> {
    // Expected length: exact, or multiple of it for lists.
    let (spec, unit, list) = match code {
        1 => (&SUBNET_MASK, 4, false),
        3 => (&ROUTER, 4, true),
        6 => (&NAME_SERVER, 4, true),
        12 => (&HOST_NAME, 1, true),
        15 => (&DOMAIN_NAME, 1, true),
        50 => (&REQUESTED_ADDRESS, 4, false),
        51 => (&LEASE_TIME, 4, false),
        53 => (&MESSAGE_TYPE, 1, false),
        54 => (&SERVER_ID, 4, false),
        55 => (&REQUEST_ITEM, 1, true),
        58 => (&RENEWAL_TIME, 4, false),
        59 => (&REBINDING_TIME, 4, false),
        _ => return opaque(cx, value, &OPTION_VALUE, len.into()),
    };
    let valid = if list { len > 0 && len.is_multiple_of(unit) } else { len == unit };
    if !valid {
        let max = if list { u8::MAX - u8::MAX % unit } else { unit };
        let kind = DiagnosticKind::InvalidLength {
            declared: len.into(),
            min: unit.into(),
            max: max.into(),
        };
        cx.report(kind, value.range());
        return opaque(cx, value, &OPTION_VALUE, len.into());
    }
    if spec.kind == FieldKind::Text {
        return raw(cx, value, spec, len.into(), StoredValue::Text).map(drop);
    }
    for _ in 0..len / unit {
        match (spec.kind, unit) {
            (FieldKind::Ipv4, _) => address(cx, value, spec)?,
            (_, 4) => cx.u32(value, spec).map(drop)?,
            _ => cx.u8(value, spec).map(drop)?,
        }
    }
    Ok(())
}

fn operation_name(value: u64) -> Option<&'static str> {
    match value {
        1 => Some("Request"),
        2 => Some("Reply"),
        _ => None,
    }
}

fn message_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Discover",
        2 => "Offer",
        3 => "Request",
        4 => "Decline",
        5 => "ACK",
        6 => "NAK",
        7 => "Release",
        8 => "Inform",
        _ => return None,
    })
}

fn option_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Pad",
        1 => "Subnet Mask",
        2 => "Time Offset",
        3 => "Router",
        6 => "Domain Name Server",
        12 => "Host Name",
        15 => "Domain Name",
        26 => "Interface MTU",
        28 => "Broadcast Address",
        31 => "Router Discovery",
        33 => "Static Route",
        42 => "NTP Servers",
        43 => "Vendor Specific",
        44 => "NetBIOS Name Server",
        46 => "NetBIOS Node Type",
        47 => "NetBIOS Scope",
        50 => "Requested Address",
        51 => "Lease Time",
        52 => "Option Overload",
        53 => "Message Type",
        54 => "Server Identifier",
        55 => "Parameter Request List",
        56 => "Message",
        57 => "Maximum Message Size",
        58 => "Renewal Time",
        59 => "Rebinding Time",
        60 => "Vendor Class Identifier",
        61 => "Client Identifier",
        66 => "TFTP Server Name",
        67 => "Boot File Name",
        81 => "Client FQDN",
        82 => "Relay Agent Information",
        108 => "IPv6-Only Preferred",
        114 => "Captive Portal",
        119 => "Domain Search",
        121 => "Classless Static Route",
        249 => "Classless Static Route (Microsoft)",
        252 => "Web Proxy Auto-Discovery",
        255 => "End",
        _ => return None,
    })
}
