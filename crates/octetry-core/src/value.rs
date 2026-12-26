use crate::{ByteRange, Timestamp};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Value as stored in the tree: `Copy` and without a lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoredValue {
    /// Structural node without a value of its own.
    None,
    /// Expected field that could not be read.
    Unavailable,
    /// Boolean.
    Bool(bool),
    /// Unsigned integer; also carries ports and enumerations (see `FieldKind`).
    Unsigned(u64),
    /// Signed integer.
    Signed(i64),
    /// MAC address.
    Mac([u8; 6]),
    /// IPv4 address.
    Ipv4(Ipv4Addr),
    /// IPv6 address.
    Ipv6(Ipv6Addr),
    /// Instant.
    Timestamp(Timestamp),
    /// Packet bytes, designated by their range.
    Bytes(ByteRange),
    /// Packet text, designated by its range.
    Text(ByteRange),
    /// Text rebuilt during dissection, such as a decompressed DNS name.
    Built(BuiltText),
}

/// Text held by the `Dissection` itself. Only `DissectionContext::add_text` makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuiltText(pub(crate) ByteRange);

/// Resolved value, borrowed from the packet. This is what consumers see.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum FieldValue<'a> {
    /// Structural node without a value of its own.
    None,
    /// Expected field that could not be read.
    Unavailable,
    /// Boolean.
    Bool(bool),
    /// Unsigned integer; also carries ports and enumerations (see `FieldKind`).
    Unsigned(u64),
    /// Signed integer.
    Signed(i64),
    /// MAC address.
    Mac([u8; 6]),
    /// IPv4 address.
    Ipv4(Ipv4Addr),
    /// IPv6 address.
    Ipv6(Ipv6Addr),
    /// Instant.
    Timestamp(Timestamp),
    /// Borrowed bytes.
    Bytes(&'a [u8]),
    /// Borrowed text, valid UTF-8.
    Str(&'a str),
}

impl StoredValue {
    /// Resolves the value. Text that is not UTF-8 is returned as raw bytes.
    ///
    /// `Built` text lives in the `Dissection`, not in the packet: it is `Unavailable`
    /// here and `FieldRef::value` must be used instead.
    pub fn resolve(self, packet: &[u8]) -> FieldValue<'_> {
        self.resolve_with(packet, "")
    }
    pub(crate) fn resolve_with<'a>(self, packet: &'a [u8], built: &'a str) -> FieldValue<'a> {
        let bytes = |r: ByteRange| r.slice(packet);
        match self {
            Self::None => FieldValue::None,
            Self::Unavailable => FieldValue::Unavailable,
            Self::Bool(v) => FieldValue::Bool(v),
            Self::Unsigned(v) => FieldValue::Unsigned(v),
            Self::Signed(v) => FieldValue::Signed(v),
            Self::Mac(v) => FieldValue::Mac(v),
            Self::Ipv4(v) => FieldValue::Ipv4(v),
            Self::Ipv6(v) => FieldValue::Ipv6(v),
            Self::Timestamp(v) => FieldValue::Timestamp(v),
            Self::Bytes(r) => bytes(r).map_or(FieldValue::Unavailable, FieldValue::Bytes),
            Self::Text(r) => match bytes(r) {
                Some(b) => std::str::from_utf8(b).map_or(FieldValue::Bytes(b), FieldValue::Str),
                None => FieldValue::Unavailable,
            },
            Self::Built(BuiltText(r)) => r
                .slice(built.as_bytes())
                .and_then(|b| std::str::from_utf8(b).ok())
                .map_or(FieldValue::Unavailable, FieldValue::Str),
        }
    }
}
