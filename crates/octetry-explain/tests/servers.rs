//! Sentences for FTP, SMTP, POP3, IMAP and SSH.
#![allow(clippy::unwrap_used, reason = "test code")]

use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_explain::{Lang, headline, summary};
use octetry_protocols::default_registry;
use octetry_testkit::{packet, server_frames};

fn explain(data: &[u8], lang: Lang) -> (String, String) {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let packet = packet(data, u32::try_from(data.len()).unwrap(), 1);
    let view = engine.dissect(packet, Detail::Fields, &mut out);
    (headline(view, lang), summary(view, lang))
}

#[test]
fn every_message_is_short_and_translated() {
    for data in server_frames() {
        let (_, english) = explain(&data, Lang::En);
        for lang in Lang::ALL {
            let (short, long) = explain(&data, lang);
            assert!((4..=60).contains(&short.chars().count()), "{lang:?}: {short}");
            assert!(long.ends_with('.'), "{lang:?}: {long}");
            assert!(lang == Lang::En || long != english, "{lang:?}: {long}");
        }
    }
}

#[test]
fn headlines() {
    let actual: Vec<_> = server_frames().iter().map(|data| explain(data, Lang::En).0).collect();
    assert_eq!(
        actual,
        [
            "Accepts and continues",
            "Gives its user name",
            "Sends a password in clear text",
            "Downloads a file",
            "Refuses or reports a problem",
            "Accepts and continues",
            "Gives the sender of a mail",
            "Sends a password in clear text",
            "Accepts and continues",
            "Asks for a mail",
            "Refuses or reports a problem",
            "Sends a password in clear text",
            "Sends information",
            "Asks for a mail",
            "Sends information",
            "Introduces its SSH program",
            "Lists the encryption it accepts",
            "Agrees on the encryption keys",
        ]
    );
}

/// The sentence warns, without repeating the secret.
#[test]
fn passwords_are_not_repeated() {
    for data in server_frames() {
        for lang in Lang::ALL {
            let (short, long) = explain(&data, lang);
            assert!(!short.contains("hunter2") && !long.contains("hunter2"), "{long}");
            assert!(!long.contains("AGJvYgBodW50ZXIy"), "{long}");
        }
    }
}
