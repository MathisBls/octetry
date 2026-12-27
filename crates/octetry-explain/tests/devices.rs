//! Sentences for calls, shared files, connected objects and network equipment.
#![allow(clippy::unwrap_used, reason = "test code")]

use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_explain::{Lang, headline, summary};
use octetry_protocols::default_registry;
use octetry_testkit::{device_frames, packet};

fn explain(data: &[u8], lang: Lang) -> (String, String) {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let packet = packet(data, u32::try_from(data.len()).unwrap(), 1);
    let view = engine.dissect(packet, Detail::Fields, &mut out);
    (headline(view, lang), summary(view, lang))
}

#[test]
fn every_message_is_short_and_translated() {
    for data in device_frames() {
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
    let actual: Vec<_> = device_frames().iter().map(|data| explain(data, Lang::En).0).collect();
    assert_eq!(
        actual,
        [
            "Asks for its public address",
            "Gives a public address",
            "Refuses a request about addresses",
            "Prepares a relay for a call",
            "Sends sound or video",
            "Starts a call",
            "The call is in progress",
            "Accepts what was asked",
            "Does not accept what was asked",
            "Says where to be called",
            "Ends a call",
            "Sends a message about a call",
            "Shared files: open a file or folder",
            "Shared files: request accepted",
            "Shared files: the exchange continues",
            "Shared files: request refused",
            "Encrypted file sharing",
            "Uses an old version of file sharing",
            "Connects to the message server",
            "Accepts the connection",
            "Refuses the connection",
            "Publishes a value",
            "Subscribes to a topic",
            "Confirms a message",
            "Checks that the connection is alive",
            "Ends the connection",
            "Reads values of a device",
            "Gives the values asked",
            "Changes a setting of a device",
            "Reports an event",
            "Protected monitoring message",
            "Is the central switch of the network",
            "Names the central switch",
            "Reports a change in the network",
        ]
    );
}

/// The sentence warns, without repeating the secret.
#[test]
fn passwords_are_not_repeated() {
    for data in device_frames() {
        for lang in Lang::ALL {
            let (short, long) = explain(&data, lang);
            assert!(!short.contains("hunter2") && !long.contains("hunter2"), "{long}");
        }
    }
}
