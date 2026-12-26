use crate::{
    fields::PacketField,
    value::{KeyRange, key},
};
use octetry_core::{
    Base, CapturedPacket, DissectionView, FieldKind, FieldSpec, FieldValue, PacketStatus,
};
use std::ptr;

/// Compiled expression. Its depth is bounded by the parser.
#[derive(Debug, Clone)]
pub(crate) enum Expr {
    /// Every operand; true when there are none.
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    /// A layer of this protocol exists.
    Protocol(&'static FieldSpec),
    /// One of these fields was decoded.
    Present(Vec<&'static FieldSpec>),
    Compare {
        /// Fields and the test to apply to them. An alias whose fields have different
        /// types has several entries.
        tests: Vec<(Select, Test)>,
        /// `!=` and `not in`: a value exists, and none passes the test.
        negated: bool,
    },
}

/// Which values a comparison applies to.
#[derive(Debug, Clone)]
pub(crate) enum Select {
    Fields(Vec<&'static FieldSpec>),
    /// Every field of a type.
    Kind(FieldKind),
    Packet(PacketField),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Test {
    /// Sorted and disjoint.
    Ranges(Vec<KeyRange>),
    /// Equal to one of these texts or byte sequences.
    OneOf(Vec<Vec<u8>>),
    /// Never empty.
    Contains(Vec<u8>),
    /// Never empty. Ignores ASCII case.
    ContainsText(Vec<u8>),
}

/// Outcome of a test on several values, from the least to the most conclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Found {
    Nothing,
    Value,
    Match,
}

impl Expr {
    pub(crate) fn matches(&self, packet: &CapturedPacket<'_>, view: DissectionView<'_>) -> bool {
        match self {
            Self::And(all) => all.iter().all(|e| e.matches(packet, view)),
            Self::Or(any) => any.iter().any(|e| e.matches(packet, view)),
            Self::Not(e) => !e.matches(packet, view),
            // Layers are known even without a tree.
            Self::Protocol(root) => {
                view.layers().any(|l| ptr::eq(&raw const l.protocol().spec().root, *root))
            }
            Self::Present(specs) => values(view, |s| specs.iter().any(|f| ptr::eq(*f, s)))
                .any(|(_, value)| value != FieldValue::Unavailable),
            Self::Compare { tests, negated } => {
                let mut found = Found::Nothing;
                for (select, test) in tests {
                    found = found.max(test.search(select, packet, view));
                    if found == Found::Match {
                        return !negated;
                    }
                }
                *negated && found == Found::Value
            }
        }
    }

    pub(crate) fn needs_fields(&self) -> bool {
        match self {
            Self::And(list) | Self::Or(list) => list.iter().any(Self::needs_fields),
            Self::Not(e) => e.needs_fields(),
            Self::Protocol(_) => false,
            Self::Present(_) => true,
            Self::Compare { tests, .. } => {
                tests.iter().any(|(select, _)| !matches!(select, Select::Packet(_)))
            }
        }
    }
}

/// Values of the fields accepted by `keep`.
fn values<'a>(
    view: DissectionView<'a>,
    keep: impl Fn(&'static FieldSpec) -> bool,
) -> impl Iterator<Item = (FieldKind, FieldValue<'a>)> {
    // Every node belongs to the subtree of a layer.
    view.layers()
        .filter_map(|layer| layer.root())
        .flat_map(|root| root.descendants())
        .filter(move |field| keep(field.spec()))
        .map(|field| (field.spec().kind, field.value()))
}

impl Test {
    fn search(
        &self,
        select: &Select,
        packet: &CapturedPacket<'_>,
        view: DissectionView<'_>,
    ) -> Found {
        match select {
            // The most common case deserves its own loop.
            Select::Fields(specs) => match specs.as_slice() {
                [spec] => self.first_match(values(view, |s| ptr::eq(*spec, s))),
                specs => self.first_match(values(view, |s| specs.iter().any(|f| ptr::eq(*f, s)))),
            },
            Select::Kind(kind) => self.first_match(values(view, |s| s.kind == *kind)),
            Select::Packet(field) => {
                let (kind, value) = packet_value(*field, packet, view);
                self.first_match(std::iter::once((kind, value)))
            }
        }
    }

    fn first_match<'a>(&self, values: impl Iterator<Item = (FieldKind, FieldValue<'a>)>) -> Found {
        let mut found = Found::Nothing;
        for (kind, value) in values {
            match self.accepts(kind, value) {
                Some(true) => return Found::Match,
                Some(false) => found = Found::Value,
                None => {}
            }
        }
        found
    }

    /// `None` if the field could not be read.
    fn accepts(&self, kind: FieldKind, value: FieldValue<'_>) -> Option<bool> {
        if let Self::Ranges(ranges) = self {
            let key = key(kind, value)?;
            let after = ranges.partition_point(|&(_, end)| end < key);
            return Some(ranges.get(after).is_some_and(|&(start, _)| start <= key));
        }
        let bytes = match value {
            FieldValue::Bytes(bytes) => bytes,
            // Text that is not UTF-8 is resolved as bytes, hence the comparison of bytes.
            FieldValue::Str(text) => text.as_bytes(),
            _ => return None,
        };
        Some(match self {
            Self::Ranges(_) => false,
            Self::OneOf(list) => list.iter().any(|item| item == bytes),
            Self::Contains(part) => {
                let first = part.first();
                bytes.windows(part.len().max(1)).any(|w| w.first() == first && w == part)
            }
            Self::ContainsText(part) => {
                bytes.windows(part.len().max(1)).any(|w| w.eq_ignore_ascii_case(part))
            }
        })
    }
}

fn packet_value(
    field: PacketField,
    packet: &CapturedPacket<'_>,
    view: DissectionView<'_>,
) -> (FieldKind, FieldValue<'static>) {
    let status = |expected| FieldValue::Bool(view.dissection().status() == expected);
    let value = match field {
        PacketField::Number => FieldValue::Unsigned(packet.metadata.number),
        PacketField::Length => FieldValue::Unsigned(packet.metadata.original_len.into()),
        PacketField::CapturedLength => {
            FieldValue::Unsigned(u64::try_from(packet.data.len()).unwrap_or(u64::MAX))
        }
        PacketField::Malformed => status(PacketStatus::Malformed),
        PacketField::Truncated => status(PacketStatus::Truncated),
    };
    let kind = if matches!(value, FieldValue::Bool(_)) {
        FieldKind::Bool
    } else {
        FieldKind::Unsigned(Base::Dec)
    };
    (kind, value)
}
