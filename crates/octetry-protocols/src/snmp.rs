//! SNMP versions 1, 2c and 3 (RFC 1157, 3416 and 3412), in the BER encoding of X.690.

use crate::support::{opaque, unsigned, within, write_text};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt::{self, Write};

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const INTEGER: u8 = 0x02;
const OCTETS: u8 = 0x04;
const NULL: u8 = 0x05;
const OBJECT: u8 = 0x06;
const SEQUENCE: u8 = 0x30;
const TRAP_V1: u8 = 0xA4;
const GET_BULK: u8 = 0xA5;
/// Longest identifier written out, in characters.
const MAX_OBJECT_TEXT: usize = 512;

/// Version.
pub static VERSION: FieldSpec =
    FieldSpec::new("snmp.version", "Version", DEC).with_names(version_name);
/// Word that gives access, in clear.
pub static COMMUNITY: FieldSpec = FieldSpec::new("snmp.community", "Community", FieldKind::Text);
/// What the message does.
pub static OPERATION: FieldSpec =
    FieldSpec::new("snmp.pdu", "Operation", FieldKind::Unsigned(Base::Hex))
        .with_names(operation_name);
/// Number that links an answer to its request.
pub static REQUEST: FieldSpec = FieldSpec::new("snmp.request_id", "Request ID", FieldKind::Signed);
/// Error.
pub static ERROR: FieldSpec =
    FieldSpec::new("snmp.error_status", "Error", DEC).with_names(error_name);
/// Item in error.
pub static ERROR_INDEX: FieldSpec =
    FieldSpec::new("snmp.error_index", "Error Index", FieldKind::Signed);
/// One item.
pub static ITEM: FieldSpec = FieldSpec::new("snmp.item", "Item", FieldKind::Group);
/// What is measured.
pub static NAME: FieldSpec = FieldSpec::new("snmp.name", "Object", FieldKind::Text);
/// Integer.
pub static NUMBER: FieldSpec = FieldSpec::new("snmp.value.int", "Number", FieldKind::Signed);
/// Counter, gauge or time.
pub static COUNTER: FieldSpec = FieldSpec::new("snmp.value.uint", "Counter", DEC);
/// Text.
pub static TEXT: FieldSpec = FieldSpec::new("snmp.value.text", "Text", FieldKind::Text);
/// Address.
pub static ADDRESS: FieldSpec = FieldSpec::new("snmp.value.ipv4", "Address", FieldKind::Ipv4);
/// Another object.
pub static IDENTIFIER: FieldSpec =
    FieldSpec::new("snmp.value.oid", "Object Identifier", FieldKind::Text);
/// Other content.
pub static BYTES: FieldSpec = FieldSpec::new("snmp.value.bytes", "Content", FieldKind::Bytes);

/// Protocol description.
pub static SNMP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("snmp", "Simple Network Management Protocol", FieldKind::Protocol),
    short_name: "SNMP",
    fields: &[
        &VERSION,
        &COMMUNITY,
        &OPERATION,
        &REQUEST,
        &ERROR,
        &ERROR_INDEX,
        &ITEM,
        &NAME,
        &NUMBER,
        &COUNTER,
        &TEXT,
        &ADDRESS,
        &IDENTIFIER,
        &BYTES,
    ],
};

fn version_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "1",
        1 => "2c",
        3 => "3",
        _ => return None,
    })
}

fn operation_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0xA0 => "Get",
        0xA1 => "Get next",
        0xA2 => "Response",
        0xA3 => "Set",
        0xA4 => "Trap, version 1",
        0xA5 => "Get bulk",
        0xA6 => "Inform",
        0xA7 => "Trap",
        0xA8 => "Report",
        _ => return None,
    })
}

fn error_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "No error",
        1 => "Too big",
        2 => "No such name",
        3 => "Bad value",
        4 => "Read only",
        5 => "General error",
        6 => "No access",
        13 => "Resource unavailable",
        16 => "Authorization error",
        17 => "Not writable",
        _ => return None,
    })
}

/// SNMP dissector.
pub struct Snmp;

impl Dissector for Snmp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&SNMP)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        input.captured().first() == Some(&SEQUENCE)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let len = expect(cx, &mut input, SEQUENCE)?;
        let mut message = input.truncate(len);
        let len = expect(cx, &mut message, INTEGER)?;
        let (version, range) = integer(cx, &mut message, len)?;
        let version = u64::try_from(version).unwrap_or(u64::MAX);
        cx.add(&VERSION, StoredValue::Unsigned(version), range);
        if version > 1 {
            // Version 3 hides what it carries, or at least signs it.
            return Ok(Next::Opaque(OpaqueReason::Unsupported, message));
        }
        let len = expect(cx, &mut message, OCTETS)?;
        crate::support::raw(cx, &mut message, &COMMUNITY, len, StoredValue::Text)?;
        let (tag, tag_range, len) = element(cx, &mut message)?;
        cx.add(&OPERATION, StoredValue::Unsigned(tag.into()), tag_range);
        if tag == TRAP_V1 || operation_name(tag.into()).is_none() {
            return Ok(Next::Opaque(OpaqueReason::Unsupported, message));
        }
        within(cx, &mut message, len, |cx, input| operation(cx, input, tag))?;
        let used = len_of(&input, &message);
        cx.take(&mut input, used)?;
        Ok(if input.wire_len() == 0 { Next::Done } else { Next::Opaque(OpaqueReason::Data, input) })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(operation) = unsigned(layer.get(&OPERATION)) else {
            return match unsigned(layer.get(&VERSION)).and_then(version_name) {
                Some(version) => write!(out, "Version {version}"),
                None => Ok(()),
            };
        };
        match operation_name(operation) {
            Some(name) => out.write_str(name)?,
            None => write!(out, "Operation 0x{operation:02x}")?,
        }
        let name = layer.root().and_then(|root| crate::support::first(root, &NAME));
        if let Some(FieldValue::Str(name)) = name {
            out.write_char(' ')?;
            write_text(out, name)?;
        }
        Ok(())
    }
}

/// Bytes from the start of `outer` to where `inner`, taken from it, now stands.
fn len_of(outer: &Input<'_>, inner: &Input<'_>) -> u32 {
    inner.offset().saturating_sub(outer.offset())
}

fn operation(cx: &mut DissectionContext<'_>, input: &mut Input<'_>, tag: u8) -> Result<(), Stop> {
    let len = expect(cx, input, INTEGER)?;
    let (value, range) = integer(cx, input, len)?;
    cx.add(&REQUEST, StoredValue::Signed(value), range);
    let len = expect(cx, input, INTEGER)?;
    let (value, range) = integer(cx, input, len)?;
    let len = expect(cx, input, INTEGER)?;
    let (index, index_range) = integer(cx, input, len)?;
    // Get bulk uses these two places for how many items to repeat.
    if tag != GET_BULK {
        cx.add(&ERROR, StoredValue::Unsigned(u64::try_from(value).unwrap_or(u64::MAX)), range);
        cx.add(&ERROR_INDEX, StoredValue::Signed(index), index_range);
    }
    let len = expect(cx, input, SEQUENCE)?;
    within(cx, input, len, |cx, input| {
        while input.wire_len() > 0 {
            cx.group_from(&ITEM, StoredValue::None, input.offset(), |cx| {
                let len = expect(cx, input, SEQUENCE)?;
                within(cx, input, len, item)
            })?;
        }
        Ok(())
    })
}

fn item(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    let len = expect(cx, input, OBJECT)?;
    object(cx, input, len, &NAME)?;
    let (tag, _, len) = element(cx, input)?;
    match tag {
        INTEGER => {
            let (value, range) = integer(cx, input, len)?;
            cx.add(&NUMBER, StoredValue::Signed(value), range);
        }
        OCTETS => {
            let is_text = usize::try_from(len).ok().and_then(|len| input.captured().get(..len));
            let is_text = is_text.is_some_and(|bytes| {
                !bytes.is_empty()
                    && bytes.iter().all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            });
            if is_text {
                crate::support::raw(cx, input, &TEXT, len, StoredValue::Text)?;
            } else {
                opaque(cx, input, &BYTES, len)?;
            }
        }
        OBJECT => object(cx, input, len, &IDENTIFIER)?,
        0x40 if len == 4 => {
            let (raw, range) = cx.array::<4>(input, &ADDRESS)?;
            cx.add(&ADDRESS, StoredValue::Ipv4(raw.into()), range);
        }
        // Counter, gauge, time, large counter. A leading zero may keep them positive.
        0x41..=0x43 | 0x46 if (1..=9).contains(&len) => {
            let (bytes, range) = cx.take(input, len)?;
            let value = bytes.iter().fold(0u64, |total, byte| total << 8 | u64::from(*byte));
            cx.add(&COUNTER, StoredValue::Unsigned(value), range);
        }
        // A request holds no value.
        NULL if len == 0 => {}
        _ => opaque(cx, input, &BYTES, len)?,
    }
    Ok(())
}

/// Reads the tag and the length of an element.
fn element(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
) -> Result<(u8, ByteRange, u32), Stop> {
    let ([tag], tag_range) = cx.array(input, &BYTES)?;
    let ([first], range) = cx.array(input, &BYTES)?;
    if first < 0x80 {
        return Ok((tag, tag_range, first.into()));
    }
    // Four bytes are enough for any packet. An unknown length is not allowed here.
    let size = first & 0x7F;
    if !(1..=4).contains(&size) {
        return Err(cx.fail(DiagnosticKind::MalformedField, range));
    }
    let (bytes, _) = cx.take(input, size.into())?;
    let len = bytes.iter().fold(0u32, |total, byte| total << 8 | u32::from(*byte));
    Ok((tag, tag_range, len))
}

/// Reads an element whose tag is known in advance, and returns its length.
fn expect(cx: &mut DissectionContext<'_>, input: &mut Input<'_>, tag: u8) -> Result<u32, Stop> {
    let (found, range, len) = element(cx, input)?;
    if found == tag { Ok(len) } else { Err(cx.fail(DiagnosticKind::MalformedField, range)) }
}

fn integer(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    len: u32,
) -> Result<(i64, ByteRange), Stop> {
    let (bytes, range) = cx.take(input, len)?;
    if !(1..=8).contains(&len) {
        return Err(cx.fail(DiagnosticKind::MalformedField, range));
    }
    let is_negative = bytes.first().is_some_and(|b| b & 0x80 != 0);
    let start = if is_negative { -1i64 } else { 0 };
    Ok((bytes.iter().fold(start, |total, byte| total << 8 | i64::from(*byte)), range))
}

/// Writes an object identifier with dots. The first byte holds two numbers.
fn object(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    len: u32,
    field: &'static FieldSpec,
) -> Result<(), Stop> {
    let (bytes, range) = cx.take(input, len)?;
    let mut text = String::new();
    let mut number = 0u64;
    let mut is_open = false;
    for byte in bytes {
        // Beyond 32 bits, which no identifier may reach, the number is not meaningful.
        if number > u64::from(u32::MAX) || text.len() > MAX_OBJECT_TEXT {
            return Err(cx.fail(DiagnosticKind::MalformedField, range));
        }
        number = number << 7 | u64::from(byte & 0x7F);
        is_open = byte & 0x80 != 0;
        if is_open {
            continue;
        }
        let written = if text.is_empty() {
            let first = (number / 40).min(2);
            write!(text, "{first}.{}", number - first * 40)
        } else {
            write!(text, ".{number}")
        };
        // Writing to a string cannot fail.
        debug_assert!(written.is_ok());
        number = 0;
    }
    if is_open || text.is_empty() {
        return Err(cx.fail(DiagnosticKind::MalformedField, range));
    }
    cx.add_text(field, &text, range);
    Ok(())
}
