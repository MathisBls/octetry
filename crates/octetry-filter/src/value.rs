use crate::lexer::Token;
use octetry_core::{FieldKind, FieldSpec, FieldValue};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Inclusive range of keys.
///
/// Every scalar is mapped to a `u128` that keeps its order (see [`key`]), so that
/// equality, order, subnets, sets and names are all tests of ranges.
pub(crate) type KeyRange = (u128, u128);

/// Largest value whose name can be used in a filter. A label table is a function from
/// value to name, so names are found by trying every value.
const MAX_NAMED: u64 = 0xFFFF;

/// Names of an enumerated field, with the consecutive values that share them.
pub(crate) struct NameTable {
    pub(crate) spec: &'static FieldSpec,
    pub(crate) names: Vec<(&'static str, u64, u64)>,
}

impl NameTable {
    pub(crate) fn new(spec: &'static FieldSpec) -> Self {
        let max = match spec.kind {
            FieldKind::Bool => 1,
            FieldKind::Unsigned(_) | FieldKind::Port => MAX_NAMED,
            _ => return Self { spec, names: Vec::new() },
        };
        let mut names: Vec<(&'static str, u64, u64)> = Vec::new();
        for value in spec.value_name.iter().flat_map(|f| (0..=max).map(move |v| (v, f(v)))) {
            let (value, Some(name)) = value else { continue };
            match names.last_mut() {
                Some((last, _, end)) if *last == name && *end + 1 == value => *end = value,
                _ => names.push((name, value, value)),
            }
        }
        Self { spec, names }
    }
}

/// Position of a value in the order of its type; `None` if it cannot be read, or does not
/// have the type its description announces.
pub(crate) fn key(kind: FieldKind, value: FieldValue<'_>) -> Option<u128> {
    use FieldKind as K;
    Some(match (kind, value) {
        (K::Bool | K::Unsigned(_) | K::Port, FieldValue::Unsigned(v)) => v.into(),
        (K::Bool | K::Unsigned(_) | K::Port, FieldValue::Bool(v)) => v.into(),
        (K::Signed, FieldValue::Signed(v)) => signed_key(v),
        (K::Mac, FieldValue::Mac(v)) => big_endian(&v),
        (K::Ipv4, FieldValue::Ipv4(v)) => u32::from(v).into(),
        (K::Ipv6, FieldValue::Ipv6(v)) => v.into(),
        (K::Timestamp, FieldValue::Timestamp(v)) => time_key(v.secs, v.nanos),
        _ => return None,
    })
}

fn signed_key(value: i64) -> u128 {
    (i128::from(value) - i128::from(i64::MIN)).unsigned_abs()
}

fn time_key(secs: i64, nanos: u32) -> u128 {
    signed_key(secs) << 32 | u128::from(nanos)
}

fn big_endian(bytes: &[u8]) -> u128 {
    bytes.iter().fold(0, |value, &byte| value << 8 | u128::from(byte))
}

/// Keys designated by a literal, for a scalar field; `None` if it has another type.
pub(crate) fn scalar(
    kind: FieldKind,
    names: &NameTable,
    literal: &Token<'_>,
) -> Option<Vec<KeyRange>> {
    let text = match literal {
        Token::Word(word) => {
            if let Some(range) = parse_scalar(kind, word) {
                return Some(vec![range]);
            }
            word.as_bytes()
        }
        Token::Text(text) => text,
        _ => return None,
    };
    let named: Vec<KeyRange> = names
        .names
        .iter()
        .filter(|(name, ..)| name.as_bytes().eq_ignore_ascii_case(text))
        .map(|&(_, start, end)| (start.into(), end.into()))
        .collect();
    (!named.is_empty()).then_some(named)
}

pub(crate) fn parse_scalar(kind: FieldKind, word: &str) -> Option<KeyRange> {
    let single = |key: u128| Some((key, key));
    match kind {
        FieldKind::Bool => match word {
            _ if word.eq_ignore_ascii_case("true") => single(1),
            _ if word.eq_ignore_ascii_case("false") => single(0),
            _ => integer(word).filter(|&v| v <= 1).and_then(|v| single(v.into())),
        },
        FieldKind::Unsigned(_) => single(integer(word)?.into()),
        FieldKind::Port => single(u16::try_from(integer(word)?).ok()?.into()),
        FieldKind::Signed => single(signed_key(signed(word)?)),
        FieldKind::Mac => single(big_endian(&<[u8; 6]>::try_from(hex_groups(word)?).ok()?)),
        FieldKind::Ipv4 => {
            let (address, prefix) = split_prefix(word);
            subnet(u32::from(address.parse::<Ipv4Addr>().ok()?).into(), 32, prefix)
        }
        FieldKind::Ipv6 => {
            let (address, prefix) = split_prefix(word);
            subnet(address.parse::<Ipv6Addr>().ok()?.into(), 128, prefix)
        }
        FieldKind::Timestamp => single(timestamp(word)?),
        _ => None,
    }
}

/// Decimal, or hexadecimal after `0x`.
pub(crate) fn integer(word: &str) -> Option<u64> {
    match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => word.parse().ok(),
    }
}

fn signed(word: &str) -> Option<i64> {
    let value = match word.strip_prefix('-') {
        Some(magnitude) => -i128::from(integer(magnitude)?),
        None => integer(word)?.into(),
    };
    value.try_into().ok()
}

/// Seconds since the epoch, with up to nine decimals.
fn timestamp(word: &str) -> Option<u128> {
    let (whole, fraction) = word.split_once('.').unwrap_or((word, "0"));
    if fraction.is_empty() || fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let nanos: u32 = format!("{fraction:0<9}").parse().ok()?;
    let secs: i64 = whole.parse().ok()?;
    if whole.starts_with('-') && nanos > 0 {
        // The fraction counts forward from the second below.
        return Some(time_key(secs.checked_sub(1)?, 1_000_000_000 - nanos));
    }
    Some(time_key(secs, nanos))
}

fn split_prefix(word: &str) -> (&str, Option<&str>) {
    word.split_once('/').map_or((word, None), |(address, prefix)| (address, Some(prefix)))
}

/// Addresses sharing the first `prefix` bits of `address`. Its other bits are ignored.
fn subnet(address: u128, bits: u32, prefix: Option<&str>) -> Option<KeyRange> {
    let prefix = match prefix {
        Some(text) => text.parse().ok().filter(|&p| p <= bits)?,
        None => bits,
    };
    let host = 1u128.checked_shl(bits - prefix).map_or(u128::MAX, |size| size - 1);
    Some((address & !host, address | host))
}

/// Bytes designated by a literal: `de:ad:be:ef`, `de-ad-be-ef`, `0xdeadbeef` or a text.
pub(crate) fn bytes(literal: &Token<'_>) -> Option<Vec<u8>> {
    match literal {
        Token::Text(text) => Some(text.clone()),
        Token::Word(word) => match word.strip_prefix("0x") {
            Some(hex) => pairs(hex),
            None => hex_groups(word),
        },
        _ => None,
    }
}

/// Two or more pairs of hexadecimal digits, separated by `:` or by `-`.
fn hex_groups(word: &str) -> Option<Vec<u8>> {
    let separator = if word.contains(':') { ':' } else { '-' };
    let groups = word.split(separator).map(|g| pairs(g).filter(|b| b.len() == 1));
    groups.collect::<Option<Vec<_>>>().filter(|g| g.len() > 1).map(|g| g.concat())
}

fn pairs(hex: &str) -> Option<Vec<u8>> {
    let digit = |b: &u8| char::from(*b).to_digit(16).and_then(|d| u8::try_from(d).ok());
    if hex.is_empty() || !hex.len().is_multiple_of(2) {
        return None;
    }
    let pair = |pair: &[u8]| pair.iter().try_fold(0, |value, b| Some(value << 4 | digit(b)?));
    hex.as_bytes().chunks(2).map(pair).collect()
}

/// Type of a field, for error messages.
pub(crate) fn describe(kind: FieldKind) -> &'static str {
    match kind {
        FieldKind::Protocol => "a protocol",
        FieldKind::Group => "a group of fields",
        FieldKind::Bool => "true or false",
        FieldKind::Unsigned(_) => "a number",
        FieldKind::Signed => "a signed number",
        FieldKind::Port => "a port",
        FieldKind::Mac => "a MAC address",
        FieldKind::Ipv4 => "an IPv4 address",
        FieldKind::Ipv6 => "an IPv6 address",
        FieldKind::Timestamp => "a time",
        FieldKind::Bytes => "a sequence of bytes",
        FieldKind::Text => "a text",
        _ => "of a type that filters do not support",
    }
}

/// Literals accepted by a field, for error messages.
pub(crate) fn expected(kind: FieldKind, named: bool) -> &'static str {
    match kind {
        FieldKind::Bool => "`true`, `false`, 1 or 0",
        FieldKind::Unsigned(_) if named => "a number such as 6 or 0x06, or the name of a value",
        FieldKind::Unsigned(_) => "a positive number such as 64 or 0x40",
        FieldKind::Signed => "a number such as -5",
        FieldKind::Port => "a port from 0 to 65535",
        FieldKind::Mac => "a MAC address such as 02:00:00:00:00:01",
        FieldKind::Ipv4 => "an IPv4 address or subnet such as 192.168.1.10 or 10.0.0.0/8",
        FieldKind::Ipv6 => "an IPv6 address or subnet such as 2001:db8::1 or fe80::/10",
        FieldKind::Timestamp => "seconds since 1970 such as 1700000000.25",
        FieldKind::Bytes => {
            "bytes such as 02:04:05:b4 or 0x020405b4, or text between double quotes"
        }
        _ => "text between double quotes",
    }
}
