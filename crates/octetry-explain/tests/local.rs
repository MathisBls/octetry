//! Sentences for NTP, IGMP, LLDP and SSDP.
#![allow(clippy::unwrap_used, reason = "test code")]

use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_explain::{Lang, headline, summary};
use octetry_protocols::default_registry;
use octetry_testkit::{
    Ipv4Builder, ethernet, igmp, lldp, lldp_element, local_frames, ntp, packet, ssdp, udp,
};

const HOST: [u8; 4] = [192, 168, 1, 10];
const PEER: [u8; 4] = [192, 0, 2, 1];
const GROUP: [u8; 4] = [239, 1, 2, 3];

fn explain(data: &[u8], lang: Lang) -> (String, String) {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let packet = packet(data, u32::try_from(data.len()).unwrap(), 1);
    let view = engine.dissect(packet, Detail::Fields, &mut out);
    (headline(view, lang), summary(view, lang))
}

/// `en`, `fr` of the headline, then of the summary, typed with ordinary spaces.
#[track_caller]
fn expect(data: &[u8], expected: [&str; 4]) {
    let (en, fr) = (explain(data, Lang::En), explain(data, Lang::Fr));
    let actual = [en.0, fr.0, en.1, fr.1].map(|text| text.replace('\u{a0}', " "));
    assert_eq!(actual, expected);
}

fn over_udp(port: u16, payload: &[u8]) -> Vec<u8> {
    ethernet(0x0800, &Ipv4Builder::new(17, HOST, PEER).build(&udp(port, port, payload)))
}

fn over_ip(payload: &[u8]) -> Vec<u8> {
    ethernet(0x0800, &Ipv4Builder::new(2, HOST, GROUP).build(payload))
}

#[test]
fn every_message_is_short_and_translated() {
    for data in local_frames() {
        let (_, english) = explain(&data, Lang::En);
        for lang in Lang::ALL {
            let (short, long) = explain(&data, lang);
            assert!((4..=60).contains(&short.chars().count()), "{lang:?}: {short}");
            assert!(long.ends_with('.'), "{lang:?}: {long}");
            assert!(lang == Lang::En || long != english, "{lang:?}: {long}");
            for wrong in [" :", " ;", " ?", " !", " »", "« "] {
                assert!(lang != Lang::Fr || !long.contains(wrong), "{long}");
            }
        }
    }
}

#[test]
fn time() {
    expect(
        &over_udp(123, &ntp(0x23, 0, [0; 4], [0; 4])),
        [
            "Asks for the time",
            "Demande l'heure",
            "192.168.1.10 asks 192.0.2.1 for the time, to check or set its clock (NTP).",
            "192.168.1.10 demande l'heure à 192.0.2.1, pour vérifier ou régler son horloge (NTP).",
        ],
    );
    expect(
        &over_udp(123, &ntp(0x24, 2, PEER, [1; 4])),
        [
            "Gives the time",
            "Donne l'heure",
            "192.168.1.10 gives the time to 192.0.2.1 (NTP). Distance to a reference clock: 2, where 1 is the closest.",
            "192.168.1.10 donne l'heure à 192.0.2.1 (NTP). Distance jusqu'à une horloge de référence : 2, 1 étant la plus proche.",
        ],
    );
    let (short, long) = explain(&over_udp(123, &ntp(0x24, 0, *b"RATE", [0; 4])), Lang::En);
    assert_eq!(short, "Does not give the time");
    assert!(long.contains("Code: RATE."), "{long}");
    // Leap indicator 3: the clock is not set, whatever the stratum.
    let (short, _) = explain(&over_udp(123, &ntp(0xE4, 2, [0; 4], [0; 4])), Lang::En);
    assert_eq!(short, "Says that its clock is not set");
    // A control message says nothing about the time.
    let (short, _) = explain(&over_udp(123, &[0x16; 12]), Lang::En);
    assert_eq!(short, "Sends 12 bytes");
}

#[test]
fn groups() {
    let short = |kind, rest: &[u8]| explain(&over_ip(&igmp(kind, 0, rest)), Lang::En).0;
    assert_eq!(short(0x11, &[0; 4]), "Asks who follows multicast groups");
    assert_eq!(short(0x11, &GROUP), "Who follows the group 239.1.2.3?");
    assert_eq!(short(0x16, &GROUP), "Follows the group 239.1.2.3");
    assert_eq!(short(0x17, &GROUP), "Leaves the group 239.1.2.3");
    let record = |kind, sources: &[u8]| {
        let count = u8::try_from(sources.len() / 4).unwrap();
        [&[0, 0, 0, 1, kind, 0, 0, count][..], &GROUP, sources].concat()
    };
    assert_eq!(short(0x22, &record(4, &[])), "Follows the group 239.1.2.3");
    assert_eq!(short(0x22, &record(3, &[])), "Leaves the group 239.1.2.3");
    // With sources, the same type means something else.
    assert_eq!(short(0x22, &record(3, &PEER)), "Updates its multicast groups");
    let two = [&[0, 0, 0, 2, 4, 0, 0, 0][..], &GROUP, &[3, 0, 0, 0], &GROUP].concat();
    assert_eq!(short(0x22, &two), "Updates its multicast groups");
}

#[test]
fn neighbors() {
    expect(
        &ethernet(0x88CC, &lldp(120)),
        [
            "Introduces itself to its neighbor",
            "Se présente à son voisin",
            "The device \"switch-1\" introduces itself to the one at the other end of the cable (LLDP). Its port: \"ge-0/0/7\".",
            "L'appareil « switch-1 » se présente à celui qui est à l'autre bout du câble (LLDP). Son port : « ge-0/0/7 ».",
        ],
    );
    assert_eq!(explain(&ethernet(0x88CC, &lldp(0)), Lang::En).0, "Leaves the network");
    // Without a name, the address of the frame identifies the device.
    let (_, long) = explain(&ethernet(0x88CC, &lldp_element(3, &[0, 9])), Lang::En);
    assert!(long.starts_with("The device 02:00:00:00:00:01 introduces itself"), "{long}");
}

#[test]
fn devices() {
    let short = |lines: &[&str]| explain(&over_udp(1900, &ssdp(lines)), Lang::En).0;
    assert_eq!(short(&["M-SEARCH * HTTP/1.1"]), "Looks for devices on the local network");
    assert_eq!(short(&["HTTP/1.1 200 OK"]), "Answers a search for devices");
    assert_eq!(short(&["NOTIFY * HTTP/1.1", "NTS: ssdp:byebye"]), "Says that it is leaving");
    let (short, long) = explain(
        &over_udp(1900, &ssdp(&["NOTIFY * HTTP/1.1", "NTS: ssdp:alive", "NT: upnp:rootdevice"])),
        Lang::Fr,
    );
    assert_eq!(short, "S'annonce sur le réseau local");
    assert!(long.replace('\u{a0}', " ").ends_with("Type : « upnp:rootdevice »."), "{long}");
}
