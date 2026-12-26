use octetry_capfile::TimestampPrecision;
use octetry_core::{Base, FieldKind, FieldSpec, FieldValue, Timestamp, is_unsafe_char};
use std::fmt::Write as _;

/// Bytes shown before a longer value is cut.
const MAX_BYTES: usize = 64;

/// Value of a field, for a human. Text comes from the network: its unsafe
/// characters are escaped.
pub fn display_value(spec: &FieldSpec, value: FieldValue<'_>) -> String {
    match value {
        FieldValue::None => String::new(),
        FieldValue::Unavailable => "not available".to_owned(),
        FieldValue::Bool(true) => "yes".to_owned(),
        FieldValue::Bool(false) => "no".to_owned(),
        FieldValue::Unsigned(value) => {
            let number = match spec.kind {
                FieldKind::Unsigned(Base::Hex) => format!("0x{value:04x}"),
                _ => value.to_string(),
            };
            match spec.value_name.and_then(|name| name(value)) {
                Some(name) => format!("{name} ({number})"),
                None => number,
            }
        }
        FieldValue::Signed(value) => value.to_string(),
        FieldValue::Mac([a, b, c, d, e, f]) => {
            format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
        }
        FieldValue::Ipv4(ip) => ip.to_string(),
        FieldValue::Ipv6(ip) => ip.to_string(),
        FieldValue::Timestamp(Timestamp { secs, nanos }) => format!("{secs}.{nanos:09}"),
        FieldValue::Bytes(bytes) => hexadecimal(bytes),
        FieldValue::Str(text) => escape_unsafe(text),
        // `FieldValue` can grow: an unknown value is visible instead of silently missing.
        other => format!("{other:?}"),
    }
}

/// Replaces the characters that could act on the display by an escape such as `\u{202e}`.
fn escape_unsafe(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe_char(c) {
            safe.extend(c.escape_default());
        } else {
            safe.push(c);
        }
    }
    safe
}

fn hexadecimal(bytes: &[u8]) -> String {
    let mut text = String::new();
    for (i, byte) in bytes.iter().take(MAX_BYTES).enumerate() {
        let space = if i == 0 { "" } else { " " };
        let _ = write!(text, "{space}{byte:02x}");
    }
    if bytes.len() > MAX_BYTES {
        let _ = write!(text, " … ({} bytes)", bytes.len());
    }
    text
}

/// Seconds since `start`; negative if the packet is older.
pub fn elapsed(start: Timestamp, now: Timestamp, precision: TimestampPrecision) -> String {
    let nanos = |t: Timestamp| i128::from(t.secs) * 1_000_000_000 + i128::from(t.nanos);
    let delta = nanos(now) - nanos(start);
    let sign = if delta < 0 { "-" } else { "" };
    let delta = delta.unsigned_abs();
    let (secs, fraction) = (delta / 1_000_000_000, delta % 1_000_000_000);
    match precision {
        TimestampPrecision::Micros => format!("{sign}{secs}.{:06}", fraction / 1_000),
        TimestampPrecision::Nanos => format!("{sign}{secs}.{fraction:09}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_time_can_be_negative() {
        let at = |secs, nanos| Timestamp { secs, nanos };
        let micros = TimestampPrecision::Micros;
        assert_eq!(elapsed(at(10, 0), at(11, 3_421_000), micros), "1.003421");
        assert_eq!(elapsed(at(10, 0), at(9, 500_000_000), micros), "-0.500000");
        assert_eq!(elapsed(at(1, 5), at(1, 6), TimestampPrecision::Nanos), "0.000000001");
    }

    #[test]
    fn values_are_readable_and_harmless() {
        fn name(value: u64) -> Option<&'static str> {
            (value == 6).then_some("TCP")
        }
        let decimal = FieldSpec::new("a", "A", FieldKind::Unsigned(Base::Dec)).with_names(name);
        assert_eq!(display_value(&decimal, FieldValue::Unsigned(6)), "TCP (6)");
        assert_eq!(display_value(&decimal, FieldValue::Unsigned(7)), "7");
        let hex = FieldSpec::new("b", "B", FieldKind::Unsigned(Base::Hex));
        assert_eq!(display_value(&hex, FieldValue::Unsigned(0x800)), "0x0800");
        let text = FieldSpec::new("c", "C", FieldKind::Text);
        assert_eq!(display_value(&text, FieldValue::Str("é\u{1b}[31m")), "é\\u{1b}[31m");
        let reversed = display_value(&text, FieldValue::Str("a\u{202e}txt.exe\u{85}\u{200b}\n"));
        assert_eq!(reversed, "a\\u{202e}txt.exe\\u{85}\\u{200b}\\n");
        let long = display_value(&text, FieldValue::Bytes(&[0xab; 100]));
        assert!(long.ends_with("ab … (100 bytes)"), "{long}");
    }
}
