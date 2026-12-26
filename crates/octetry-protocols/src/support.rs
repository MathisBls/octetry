//! Helpers shared by the application protocols.

use octetry_core::{
    ByteRange, DiagnosticKind, DissectionContext, FieldRef, FieldSpec, FieldValue, Input,
    LayerView, Stop, StoredValue,
};
use std::fmt;

/// Characters kept from one value in a summary.
const MAX_SUMMARY_TEXT: usize = 100;

pub(crate) fn len32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Consumes `len` bytes that `spec` describes. `value` is `StoredValue::Bytes` or
/// `StoredValue::Text`.
pub(crate) fn raw<'a>(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'a>,
    spec: &'static FieldSpec,
    len: u32,
    value: fn(ByteRange) -> StoredValue,
) -> Result<&'a [u8], Stop> {
    let at = ByteRange::at(input.offset(), 0);
    match cx.take(input, len) {
        Ok((bytes, range)) => {
            cx.add(spec, value(range), range);
            Ok(bytes)
        }
        Err(stop) => {
            cx.add(spec, StoredValue::Unavailable, at);
            Err(stop)
        }
    }
}

/// Like `raw` for opaque bytes, but keeps the part that is present when some is missing.
pub(crate) fn opaque(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
    len: u32,
) -> Result<(), Stop> {
    let present = len.min(len32(input.captured().len()));
    // Asked for before anything is consumed, so that a failure states the whole length.
    let missing = if present < len { cx.take(input, len).err() } else { None };
    if present > 0 {
        raw(cx, input, spec, present, StoredValue::Bytes)?;
    }
    missing.map_or(Ok(()), Err)
}

/// Runs `body` on the next `len` bytes, then steps over them.
pub(crate) fn within<'a>(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'a>,
    len: u32,
    body: impl FnOnce(&mut DissectionContext<'_>, &mut Input<'a>) -> Result<(), Stop>,
) -> Result<(), Stop> {
    let mut part = input.truncate(len);
    body(cx, &mut part)?;
    if part.wire_len() > 0 {
        cx.report(DiagnosticKind::Anomaly("unused bytes at the end of a structure"), part.range());
    }
    cx.take(input, len)?;
    Ok(())
}

/// Reads and emits a big-endian 24-bit integer.
pub(crate) fn u24(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    spec: &'static FieldSpec,
) -> Result<u32, Stop> {
    let ([a, b, c], range) = cx.array(input, spec)?;
    let value = u32::from_be_bytes([0, a, b, c]);
    cx.add(spec, StoredValue::Unsigned(value.into()), range);
    Ok(value)
}

pub(crate) fn unsigned(value: Option<FieldValue<'_>>) -> Option<u64> {
    match value {
        Some(FieldValue::Unsigned(v)) => Some(v),
        _ => None,
    }
}

/// First field described by `spec` below `scope`.
pub(crate) fn first<'a>(scope: FieldRef<'a>, spec: &'static FieldSpec) -> Option<FieldValue<'a>> {
    scope.descendants().find(|f| std::ptr::eq(f.spec(), spec)).map(|f| f.value())
}

/// Direct children of the layer described by `spec`.
pub(crate) fn children<'a>(
    layer: LayerView<'a>,
    spec: &'static FieldSpec,
) -> impl Iterator<Item = FieldRef<'a>> {
    layer
        .root()
        .into_iter()
        .flat_map(|root| root.children())
        .filter(move |f| std::ptr::eq(f.spec(), spec))
}

/// Name of an enumerated value, or its number.
pub(crate) fn write_name(
    out: &mut dyn fmt::Write,
    spec: &'static FieldSpec,
    value: u64,
) -> fmt::Result {
    match spec.value_name.and_then(|name| name(value)) {
        Some(name) => out.write_str(name),
        None => write!(out, "{value}"),
    }
}

/// Writes text from the network on one line: control and invisible characters, which could
/// drive a terminal or reorder the display, are escaped; long text is cut.
pub(crate) fn write_text(out: &mut dyn fmt::Write, text: &str) -> fmt::Result {
    for (count, c) in text.chars().enumerate() {
        if count == MAX_SUMMARY_TEXT {
            return out.write_char('…');
        }
        if c == ' ' || c.is_ascii_graphic() {
            out.write_char(c)?;
        } else {
            write!(out, "{}", c.escape_debug())?;
        }
    }
    Ok(())
}

pub(crate) fn write_value(out: &mut dyn fmt::Write, value: FieldValue<'_>) -> fmt::Result {
    match value {
        FieldValue::Str(text) => write_text(out, text),
        FieldValue::Ipv4(v) => write!(out, "{v}"),
        FieldValue::Ipv6(v) => write!(out, "{v}"),
        FieldValue::Unsigned(v) => write!(out, "{v}"),
        FieldValue::Bytes(bytes) => write!(out, "({} bytes)", bytes.len()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_text_is_harmless_in_a_summary() {
        let mut out = String::new();
        write_text(&mut out, "a\x1b[31m\r\n\u{202E}é\\\"").unwrap();
        assert_eq!(out, "a\\u{1b}[31m\\r\\n\\u{202e}é\\\"");
        out.clear();
        write_text(&mut out, &"x".repeat(5000)).unwrap();
        assert_eq!(out.chars().count(), MAX_SUMMARY_TEXT + 1);
    }
}
