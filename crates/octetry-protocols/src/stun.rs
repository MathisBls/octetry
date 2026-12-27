//! STUN (RFC 8489), with the attributes of TURN (RFC 8656) and ICE (RFC 8445).

use crate::support::{opaque, raw, unsigned, within, write_text};
use octetry_core::{
    Base, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input, LayerView, Next,
    OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
/// Fixed value that tells STUN apart.
const COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const HEADER_LEN: u32 = 20;
/// Port of STUN servers.
pub(crate) const PORT_NUMBER: u16 = 3478;

/// Method and class together.
pub static TYPE: FieldSpec = FieldSpec::new("stun.type", "Message Type", HEX);
/// Request, success, and so on.
pub static CLASS: FieldSpec =
    FieldSpec::new("stun.type.class", "Class", DEC).with_names(class_name);
/// What is asked.
pub static METHOD: FieldSpec =
    FieldSpec::new("stun.type.method", "Method", HEX).with_names(method_name);
/// Length without the header.
pub static LENGTH: FieldSpec = FieldSpec::new("stun.length", "Message Length", DEC);
/// Number that links an answer to its request.
pub static TRANSACTION: FieldSpec = FieldSpec::new("stun.id", "Transaction ID", FieldKind::Bytes);
/// One attribute.
pub static ATTRIBUTE: FieldSpec = FieldSpec::new("stun.attribute", "Attribute", FieldKind::Group);
/// Attribute type.
pub static ATTRIBUTE_TYPE: FieldSpec =
    FieldSpec::new("stun.att.type", "Attribute Type", HEX).with_names(attribute_name);
/// Attribute length.
pub static ATTRIBUTE_LEN: FieldSpec = FieldSpec::new("stun.att.length", "Attribute Length", DEC);
/// Content that is not decoded.
pub static VALUE: FieldSpec = FieldSpec::new("stun.att.value", "Value", FieldKind::Bytes);
/// Text of an attribute.
pub static TEXT: FieldSpec = FieldSpec::new("stun.att.text", "Text", FieldKind::Text);
/// IPv4 address.
pub static IPV4: FieldSpec = FieldSpec::new("stun.att.ipv4", "IPv4 Address", FieldKind::Ipv4);
/// IPv6 address.
pub static IPV6: FieldSpec = FieldSpec::new("stun.att.ipv6", "IPv6 Address", FieldKind::Ipv6);
/// Port.
pub static PORT: FieldSpec = FieldSpec::new("stun.att.port", "Port", FieldKind::Port);
/// Error code.
pub static ERROR: FieldSpec = FieldSpec::new("stun.att.error", "Error Code", DEC);

/// Protocol description.
pub static STUN: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("stun", "Session Traversal Utilities for NAT", FieldKind::Protocol),
    short_name: "STUN",
    fields: &[
        &TYPE,
        &CLASS,
        &METHOD,
        &LENGTH,
        &TRANSACTION,
        &ATTRIBUTE,
        &ATTRIBUTE_TYPE,
        &ATTRIBUTE_LEN,
        &VALUE,
        &TEXT,
        &IPV4,
        &IPV6,
        &PORT,
        &ERROR,
    ],
};

fn class_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Request",
        1 => "Indication",
        2 => "Success",
        3 => "Error",
        _ => return None,
    })
}

fn method_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Binding",
        3 => "Allocate",
        4 => "Refresh",
        6 => "Send",
        7 => "Data",
        8 => "Create permission",
        9 => "Channel bind",
        _ => return None,
    })
}

fn attribute_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x0001 => "Mapped address",
        0x0006 => "Username",
        0x0008 => "Message integrity",
        0x0009 => "Error code",
        0x000A => "Unknown attributes",
        0x000C => "Channel number",
        0x000D => "Lifetime",
        0x0012 => "Peer address",
        0x0013 => "Data",
        0x0014 => "Realm",
        0x0015 => "Nonce",
        0x0016 => "Relayed address",
        0x0019 => "Requested transport",
        0x001C => "Message integrity, SHA-256",
        0x0020 => "Mapped address, XOR",
        0x0024 => "Priority",
        0x0025 => "Use candidate",
        0x8022 => "Software",
        0x8023 => "Alternate server",
        0x8028 => "Fingerprint",
        0x8029 => "ICE controlled",
        0x802A => "ICE controlling",
        _ => return None,
    })
}

/// The first two bits are zero, the length is a multiple of four that fits, and the fixed
/// value is there: enough to recognize STUN on any port.
pub(crate) fn is_message(input: Input<'_>) -> bool {
    let [a, _, len_high, len_low, c0, c1, c2, c3, ..] = *input.captured() else { return false };
    let len = u32::from(u16::from_be_bytes([len_high, len_low]));
    a < 0x40
        && [c0, c1, c2, c3] == COOKIE
        && len.is_multiple_of(4)
        && len + HEADER_LEN == input.wire_len()
}

/// STUN dissector.
pub struct Stun;

impl Dissector for Stun {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&STUN)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        is_message(input)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        if !is_message(input) {
            return Ok(Next::Opaque(OpaqueReason::Data, input));
        }
        let (raw_type, range) = cx.array(&mut input, &TYPE)?;
        let kind = u16::from_be_bytes(raw_type);
        cx.group(&TYPE, StoredValue::Unsigned(kind.into()), range, |cx| {
            // The two bits of the class are in the middle of those of the method.
            let class = kind >> 4 & 1 | kind >> 7 & 2;
            let method = kind & 0xF | kind >> 1 & 0x70 | kind >> 2 & 0xF80;
            cx.add(&CLASS, StoredValue::Unsigned(class.into()), range);
            cx.add(&METHOD, StoredValue::Unsigned(method.into()), range);
        });
        cx.u16(&mut input, &LENGTH)?;
        cx.take(&mut input, 4)?;
        let id = raw(cx, &mut input, &TRANSACTION, 12, StoredValue::Bytes)?;
        while input.wire_len() > 0 {
            cx.group_from(&ATTRIBUTE, StoredValue::None, input.offset(), |cx| {
                attribute(cx, &mut input, id)
            })?;
        }
        Ok(Next::Done)
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let all = || layer.root().into_iter().flat_map(|root| root.descendants());
        let find = |spec| all().find(|f| std::ptr::eq(f.spec(), spec)).map(|f| f.value());
        let Some(method) = unsigned(find(&METHOD)) else { return Ok(()) };
        match method_name(method) {
            Some(name) => out.write_str(name)?,
            None => write!(out, "Method 0x{method:03x}")?,
        }
        if let Some(name) = unsigned(find(&CLASS)).and_then(class_name) {
            write!(out, " {}", name.to_ascii_lowercase())?;
        }
        if let Some(FieldValue::Ipv4(address)) = find(&IPV4) {
            write!(out, " {address}")?;
        }
        if let Some(FieldValue::Str(text)) = find(&TEXT) {
            out.write_char(' ')?;
            write_text(out, text)?;
        }
        Ok(())
    }
}

fn attribute(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    transaction: &[u8],
) -> Result<(), Stop> {
    let kind = cx.u16(input, &ATTRIBUTE_TYPE)?;
    let len = u32::from(cx.u16(input, &ATTRIBUTE_LEN)?);
    within(cx, input, len, |cx, input| match kind {
        0x0001 | 0x8023 => address(cx, input, &[0; 16]),
        0x0012 | 0x0016 | 0x0020 => {
            let mut mask = [0; 16];
            for (to, from) in mask.iter_mut().zip(COOKIE.iter().chain(transaction)) {
                *to = *from;
            }
            address(cx, input, &mask)
        }
        0x0006 | 0x0014 | 0x0015 | 0x8022 => {
            raw(cx, input, &TEXT, len, StoredValue::Text).map(|_| ())
        }
        0x0009 => {
            cx.take(input, 2)?;
            let ([class, number], range) = cx.array(input, &ERROR)?;
            let code = u64::from(class & 7) * 100 + u64::from(number);
            cx.add(&ERROR, StoredValue::Unsigned(code), range);
            raw(cx, input, &TEXT, len.saturating_sub(4), StoredValue::Text).map(|_| ())
        }
        _ => opaque(cx, input, &VALUE, len),
    })?;
    // The length does not count the bytes that complete the last word.
    cx.take(input, len.next_multiple_of(4) - len)?;
    Ok(())
}

/// Address and port, possibly hidden from routers that would rewrite them.
fn address(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    mask: &[u8; 16],
) -> Result<(), Stop> {
    cx.take(input, 1)?;
    let ([family], _) = cx.array(input, &VALUE)?;
    let (port, port_range) = cx.array::<2>(input, &PORT)?;
    let port = u16::from_be_bytes(unmask(port, mask));
    cx.add(&PORT, StoredValue::Unsigned(port.into()), port_range);
    match family {
        1 => {
            let (raw, range) = cx.array::<4>(input, &IPV4)?;
            cx.add(&IPV4, StoredValue::Ipv4(unmask(raw, mask).into()), range);
        }
        2 => {
            let (raw, range) = cx.array::<16>(input, &IPV6)?;
            cx.add(&IPV6, StoredValue::Ipv6(unmask(raw, mask).into()), range);
        }
        _ => {
            let rest = input.wire_len();
            opaque(cx, input, &VALUE, rest)?;
        }
    }
    Ok(())
}

fn unmask<const N: usize>(mut bytes: [u8; N], mask: &[u8; 16]) -> [u8; N] {
    for (byte, mask) in bytes.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    bytes
}
