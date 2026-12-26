//! Properties of the compiler and of the evaluation on generated filters.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

mod common;

use common::{ALL_DATA, ALL_LINK, engine, packet, registry, run};
use octetry_core::{Detail, Dissection, Engine};
use octetry_filter::{Filter, complete};
use proptest::{collection::vec, prelude::*, sample::select};
use std::sync::LazyLock;

static ENGINE: LazyLock<Engine> = LazyLock::new(engine);

/// Whatever the text, the outcome is a usable filter or a located error.
fn check(source: &str) {
    match Filter::compile(source, ENGINE.registry()) {
        Ok(filter) => {
            let mut out = Dissection::default();
            let packet = packet(ALL_DATA, ALL_LINK, 0);
            filter.matches(&packet, ENGINE.dissect(packet, Detail::Fields, &mut out));
        }
        Err(error) => {
            let span = error.span();
            assert!(span.start <= span.end);
            assert!(source.get(span).is_some(), "span outside the text or inside a character");
            assert!(!error.to_string().is_empty());
            assert!(error.render(source).lines().count() >= 3);
        }
    }
}

/// Fragments that reach much deeper than random characters.
fn fragments() -> impl Strategy<Value = String> {
    let names: Vec<&'static str> = complete("", &registry()).iter().map(|s| s.name).collect();
    let syntax = vec![
        "(",
        ")",
        "{",
        "}",
        ",",
        "..",
        "==",
        "!=",
        ">",
        "<=",
        "contains",
        "in",
        "not",
        "and",
        "or",
        "!",
        "&&",
        "||",
        "port",
        "\"",
        "\"a\"",
        "\"\\xff\"",
        "\\",
        "é",
        "=",
        "0",
        "443",
        "0x",
        "0xff",
        "-",
        "-9223372036854775808",
        "18446744073709551615",
        "99999999999999999999",
        "1.2.3.4",
        "1.2.3.4/0",
        "/",
        "::",
        "::/0",
        "::1/129",
        "02:00:00:00:00:01",
        "ab:",
        "1.5",
        "-9223372036854775808.5",
        "true",
        "Shared",
        ".",
        "...",
    ];
    let item = prop_oneof![select(names), select(syntax)];
    (vec(item, 0..25), select(vec!["", " "])).prop_map(|(items, separator)| items.join(separator))
}

/// Boolean expression whose value on the test packet is known without the filter engine.
#[derive(Debug, Clone)]
enum Model {
    Atom(&'static str, bool),
    Not(Box<Model>),
    And(Box<Model>, Box<Model>),
    Or(Box<Model>, Box<Model>),
}

impl Model {
    fn value(&self) -> bool {
        match self {
            Self::Atom(_, value) => *value,
            Self::Not(a) => !a.value(),
            Self::And(a, b) => a.value() & b.value(),
            Self::Or(a, b) => a.value() | b.value(),
        }
    }
    /// Writes only the parentheses that the documented precedence requires.
    fn write(&self, words: bool, outer: u8) -> String {
        let (level, text) = match self {
            Self::Atom(text, _) => (3, (*text).to_owned()),
            Self::Not(a) => {
                (2, format!("{}{}", if words { "not " } else { "!" }, a.write(words, 2)))
            }
            Self::And(a, b) => {
                let and = if words { " and " } else { "&&" };
                (1, format!("{}{and}{}", a.write(words, 1), b.write(words, 1)))
            }
            Self::Or(a, b) => {
                let or = if words { " or " } else { "||" };
                (0, format!("{}{or}{}", a.write(words, 0), b.write(words, 0)))
            }
        };
        if level < outer { format!("({text})") } else { text }
    }
}

fn models() -> impl Strategy<Value = Model> {
    let atoms = [
        ("all", true),
        ("tcp", false),
        ("all.number == 64", true),
        ("all.port in {1..5}", false),
        ("all.group.inner != 10", false),
        ("192.168.1.10", true),
        ("malformed", false),
    ];
    let leaf = select(atoms.to_vec()).prop_map(|(text, value)| Model::Atom(text, value));
    leaf.prop_recursive(6, 40, 2, |inner| {
        let pair = (inner.clone(), inner.clone());
        prop_oneof![
            inner.prop_map(|a| Model::Not(Box::new(a))),
            pair.clone().prop_map(|(a, b)| Model::And(Box::new(a), Box::new(b))),
            pair.prop_map(|(a, b)| Model::Or(Box::new(a), Box::new(b))),
        ]
    })
}

/// At least 2000 cases; `PROPTEST_CASES` raises the count.
fn config() -> ProptestConfig {
    let default = ProptestConfig::default();
    ProptestConfig { cases: default.cases.max(2000), ..default }
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn arbitrary_text_never_panics(source in any::<String>()) {
        check(&source);
        complete(&source, ENGINE.registry());
    }

    #[test]
    fn plausible_text_never_panics(source in fragments()) {
        check(&source);
    }

    #[test]
    fn precedence_follows_the_model(model in models(), words in any::<bool>()) {
        let source = model.write(words, 0);
        prop_assert_eq!(run(&ENGINE, &source, packet(ALL_DATA, ALL_LINK, 0)), model.value());
    }

    #[test]
    fn comparisons_agree_with_integers(value in prop_oneof![60..70u64, any::<u64>()]) {
        for (operator, expected) in [
            ("==", 64 == value),
            ("!=", 64 != value),
            (">", 64 > value),
            (">=", 64 >= value),
            ("<", 64 < value),
            ("<=", 64 <= value),
        ] {
            let source = format!("all.number {operator} {value}");
            let packet = packet(ALL_DATA, ALL_LINK, 0);
            prop_assert_eq!(run(&ENGINE, &source, packet), expected, "{}", source);
        }
    }

    #[test]
    fn sets_agree_with_their_elements(
        items in vec((55..75u64, 0..6u64), 1..8),
    ) {
        let list: Vec<String> = items.iter().map(|(a, n)| format!("{a}..{}", a + n)).collect();
        let expected = items.iter().any(|&(a, n)| (a..=a + n).contains(&64));
        let source = format!("all.number in {{{}}}", list.join(", "));
        prop_assert_eq!(run(&ENGINE, &source, packet(ALL_DATA, ALL_LINK, 0)), expected);
    }

    #[test]
    fn subnets_agree_with_shifts(network in any::<u32>(), near in 0..=32u32, prefix in 0..=32u32) {
        // Shares about `near` bits with the address of the packet.
        let own = u32::from(std::net::Ipv4Addr::new(192, 168, 1, 10));
        let network = own ^ network.checked_shr(near).unwrap_or(0);
        let shift = 32 - prefix;
        let expected = own.checked_shr(shift) == network.checked_shr(shift);
        let source = format!("all.v4 == {}/{prefix}", std::net::Ipv4Addr::from(network));
        let packet = packet(ALL_DATA, ALL_LINK, 0);
        prop_assert_eq!(run(&ENGINE, &source, packet), expected, "{}", source);
    }
}
