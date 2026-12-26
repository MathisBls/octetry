use octetry_core::{Base, DissectorRegistry, FieldKind, FieldSpec};
use std::{collections::BTreeMap, ptr};

/// Property of the packet itself, outside any protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PacketField {
    Number,
    Length,
    CapturedLength,
    Malformed,
    Truncated,
}

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);

/// Pseudo fields. They take precedence over a protocol field of the same name.
static PACKET_FIELDS: [(PacketField, FieldSpec); 5] = [
    (PacketField::Number, FieldSpec::new("frame.number", "Packet Number", DEC)),
    (PacketField::Length, FieldSpec::new("frame.len", "Length on the Wire", DEC)),
    (PacketField::CapturedLength, FieldSpec::new("frame.cap_len", "Captured Length", DEC)),
    (PacketField::Malformed, FieldSpec::new("malformed", "Malformed Packet", FieldKind::Bool)),
    (PacketField::Truncated, FieldSpec::new("truncated", "Truncated Packet", FieldKind::Bool)),
];

/// What a name designates.
pub(crate) enum Resolved {
    Packet(PacketField, &'static FieldSpec),
    /// Never empty.
    Fields(Vec<&'static FieldSpec>),
}

/// Fields called `name`, directly or through an alias. ASCII case is ignored.
pub(crate) fn resolve(name: &str, registry: &DissectorRegistry) -> Option<Resolved> {
    if let Some((field, spec)) =
        PACKET_FIELDS.iter().find(|(_, spec)| spec.name.eq_ignore_ascii_case(name))
    {
        return Some(Resolved::Packet(*field, spec));
    }
    let mut found: Vec<&'static FieldSpec> = Vec::new();
    for spec in registry.fields() {
        if names(spec).any(|n| n.eq_ignore_ascii_case(name))
            && !found.iter().any(|f| ptr::eq(*f, spec))
        {
            found.push(spec);
        }
    }
    (!found.is_empty()).then_some(Resolved::Fields(found))
}

fn names(spec: &'static FieldSpec) -> impl Iterator<Item = &'static str> {
    std::iter::once(spec.name).chain(spec.aliases.iter().copied())
}

fn all_fields(registry: &DissectorRegistry) -> impl Iterator<Item = &'static FieldSpec> {
    PACKET_FIELDS.iter().map(|(_, spec)| spec).chain(registry.fields())
}

/// Name that can be used in a filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suggestion {
    /// Name to insert.
    pub name: &'static str,
    /// Human-readable name. An alias lists the fields it covers.
    pub label: String,
    /// Type of the field, or of the first field covered by an alias.
    pub kind: FieldKind,
}

/// Names starting with `prefix`, sorted; ASCII case is ignored. An empty prefix lists
/// every protocol, field and alias.
pub fn complete(prefix: &str, registry: &DissectorRegistry) -> Vec<Suggestion> {
    let mut found: BTreeMap<&'static str, (Vec<&'static str>, FieldKind)> = BTreeMap::new();
    for spec in all_fields(registry) {
        for name in names(spec) {
            let start = name.get(..prefix.len());
            if start.is_some_and(|s| s.eq_ignore_ascii_case(prefix)) {
                let (labels, _) = found.entry(name).or_insert((Vec::new(), spec.kind));
                if !labels.contains(&spec.label) {
                    labels.push(spec.label);
                }
            }
        }
    }
    let suggestion = |(name, (labels, kind)): (_, (Vec<_>, _))| Suggestion {
        name,
        label: labels.join(" or "),
        kind,
    };
    found.into_iter().map(suggestion).collect()
}

/// Known name that `name` was probably meant to be.
pub(crate) fn suggest(name: &str, registry: &DissectorRegistry) -> Option<&'static str> {
    // `tcp.syn` for `tcp.flags.syn`: right protocol, right last part.
    if let Some((protocol, last)) = name.split_once('.') {
        let shortened = all_fields(registry).flat_map(names).find(|known| {
            let mut parts = known.split('.');
            parts.next().is_some_and(|p| p.eq_ignore_ascii_case(protocol))
                && parts.next_back().is_some_and(|p| p.eq_ignore_ascii_case(last))
        });
        if shortened.is_some() {
            return shortened;
        }
    }
    closest(name, all_fields(registry).flat_map(names))
}

/// Closest candidate, if about two thirds of the letters agree.
pub(crate) fn closest(
    name: &str,
    candidates: impl Iterator<Item = &'static str>,
) -> Option<&'static str> {
    const MAX_NAME: usize = 64;
    if name.len() > MAX_NAME {
        return None;
    }
    let allowed = (name.len() / 3).max(1);
    candidates
        .filter(|c| c.len().abs_diff(name.len()) <= allowed)
        .map(|c| (distance(name.as_bytes(), c.as_bytes()), c))
        .filter(|&(d, c)| d <= allowed && d < c.len())
        .min_by_key(|&(d, _)| d)
        .map(|(_, c)| c)
}

/// Edit distance ignoring ASCII case, where swapping two neighbors counts as one edit.
fn distance(a: &[u8], b: &[u8]) -> usize {
    let mut before: Vec<usize> = Vec::new();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut last_a = None;
    for (i, x) in a.iter().map(u8::to_ascii_lowercase).enumerate() {
        let mut row = vec![i + 1];
        let mut last_b = None;
        for (j, y) in b.iter().map(u8::to_ascii_lowercase).enumerate() {
            let at = |row: &[usize], j: usize| row.get(j).copied().unwrap_or(usize::MAX - 1);
            let mut best = (at(&previous, j) + usize::from(x != y))
                .min(at(&previous, j + 1) + 1)
                .min(at(&row, j) + 1);
            if last_a == Some(y) && last_b == Some(x) {
                best = best.min(at(&before, j.saturating_sub(1)) + 1);
            }
            row.push(best);
            last_b = Some(y);
        }
        before = std::mem::replace(&mut previous, row);
        last_a = Some(x);
    }
    previous.last().copied().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::distance;

    #[test]
    fn edit_distance() {
        for (a, b, expected) in [
            ("", "", 0),
            ("", "abc", 3),
            ("abc", "", 3),
            ("abc", "ABC", 0),
            ("prot", "port", 1),
            ("kitten", "sitting", 3),
        ] {
            assert_eq!(distance(a.as_bytes(), b.as_bytes()), expected, "{a} {b}");
        }
    }
}
