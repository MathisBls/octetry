//! Plain-language explanations shown next to the technical values.
//!
//! [`summary`] says what a packet does, [`headline`] says it in a few words, [`field_help`], [`protocol_help`] and
//! [`diagnostic_help`] explain what is on screen. Texts state only what the packet
//! proves: a port suggests a service, an address is the one the packet declares.
//! The writing rules are in `docs/explanations.md`.
#![forbid(unsafe_code)]

mod devices;
mod diagnostics;
mod fields;
mod headline;
mod local;
mod lookup;
mod ports;
mod protocols;
mod servers;
mod summary;
mod tunnels;

pub use diagnostics::{diagnostic_help, diagnostic_title};
pub use fields::{field_help, missing_help};
pub use headline::headline;
pub use ports::{Transport, port_name};
pub use protocols::protocol_help;
pub use summary::summary;

/// Language of the explanations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Lang {
    /// English.
    #[default]
    En,
    /// French.
    Fr,
    /// Spanish.
    Es,
    /// German.
    De,
    /// Russian.
    Ru,
}

impl Lang {
    /// Every language, in the order of the texts.
    pub const ALL: [Self; 5] = [Self::En, Self::Fr, Self::Es, Self::De, Self::Ru];

    /// Language of a two-letter code (ISO 639-1), such as `fr`.
    pub fn from_code(code: &str) -> Option<Self> {
        Some(match code {
            "en" => Self::En,
            "fr" => Self::Fr,
            "es" => Self::Es,
            "de" => Self::De,
            "ru" => Self::Ru,
            _ => return None,
        })
    }

    /// Chooses among texts given in the order of [`Lang::ALL`].
    fn pick<T>(self, texts: [T; 5]) -> T {
        let [en, fr, es, de, ru] = texts;
        match self {
            Self::En => en,
            Self::Fr => fr,
            Self::Es => es,
            Self::De => de,
            Self::Ru => ru,
        }
    }
}

/// `format!` with one template per language: a missing one does not compile.
macro_rules! say {
    ($lang:expr, $en:literal, $fr:literal, $es:literal, $de:literal, $ru:literal $(,)?) => {
        match $lang {
            $crate::Lang::En => format!($en),
            $crate::Lang::Fr => format!($fr),
            $crate::Lang::Es => format!($es),
            $crate::Lang::De => format!($de),
            $crate::Lang::Ru => format!($ru),
        }
    };
}
pub(crate) use say;

/// Form of a Russian noun after a number: 1 байт, 2 байта, 5 байт.
pub(crate) fn russian<'a>(number: u64, one: &'a str, few: &'a str, many: &'a str) -> &'a str {
    match (number % 10, number % 100) {
        (_, 11..=14) => many,
        (1, _) => one,
        (2..=4, _) => few,
        _ => many,
    }
}

/// Five whole sentences, all different, spaced and written as their language asks.
#[cfg(test)]
fn assert_translated(texts: &[&str; 5]) {
    for (i, text) in texts.iter().enumerate() {
        assert!(text.ends_with('.') && text.chars().count() > 10, "{text}");
        assert!(!texts[..i].contains(text), "not translated: {text}");
    }
    let [_, french, .., russian] = texts;
    for wrong in [" :", " ;", " ?", " !", " »", "« "] {
        assert!(!french.contains(wrong), "ordinary space in {french}");
    }
    let formal =
        |word: &str| word.starts_with("vous") || word.starts_with("votre") || word.ends_with("ez");
    for word in french.split(|c: char| !c.is_alphabetic()) {
        assert!(!formal(word) || ["chez", "assez"].contains(&word), "use \"tu\": {french}");
    }
    assert!(russian.contains(|c| ('а'..='я').contains(&c)), "not Russian: {russian}");
}
