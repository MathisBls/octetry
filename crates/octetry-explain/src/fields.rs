//! One sentence per field, looked up by its technical name.

use crate::{Lang, protocol_help};
use octetry_core::DissectorRegistry;

mod apps;
mod devices;
mod local;
mod network;
mod servers;
mod tunnels;

/// Technical name, and its text in the order of [`Lang::ALL`].
type Entry = (&'static str, [&'static str; 5]);

/// What a field is and why one would look at it. Accepts the technical names and
/// aliases of `FieldSpec` (`tcp.seq`), and falls back to [`protocol_help`] for a
/// protocol root (`tcp`).
pub fn field_help(field_name: &str, lang: Lang) -> Option<&'static str> {
    entries()
        .find(|(name, ..)| *name == field_name)
        .map(|(_, texts)| lang.pick(*texts))
        .or_else(|| protocol_help(field_name, lang))
}

/// Names of the registered fields and protocols without help in `lang`. Each name is
/// listed once, in registration order.
pub fn missing_help(registry: &DissectorRegistry, lang: Lang) -> Vec<&'static str> {
    let mut missing = Vec::new();
    for spec in registry.fields() {
        if field_help(spec.name, lang).is_none() && !missing.contains(&spec.name) {
            missing.push(spec.name);
        }
    }
    missing
}

fn entries() -> impl Iterator<Item = &'static Entry> {
    network::ENTRIES
        .iter()
        .chain(local::ENTRIES)
        .chain(tunnels::ENTRIES)
        .chain(servers::ENTRIES)
        .chain(devices::ENTRIES)
        .chain(apps::ENTRIES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn entries_are_unique_complete_sentences() {
        let mut seen = HashSet::new();
        for (name, texts) in entries() {
            assert!(seen.insert(name), "{name} is listed twice");
            crate::assert_translated(texts);
        }
    }
}
