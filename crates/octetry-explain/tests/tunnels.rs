//! Sentences for WireGuard, VXLAN and GRE.
#![allow(clippy::unwrap_used, reason = "test code")]

use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_explain::{Lang, headline, summary};
use octetry_protocols::default_registry;
use octetry_testkit::{Ipv4Builder, ethernet, gre, packet, tunnel_frames, udp, vxlan, wireguard};

fn explain(data: &[u8], lang: Lang) -> (String, String) {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let packet = packet(data, u32::try_from(data.len()).unwrap(), 1);
    let view = engine.dissect(packet, Detail::Fields, &mut out);
    (headline(view, lang), summary(view, lang))
}

fn over(protocol: u8, payload: &[u8]) -> Vec<u8> {
    let ip = Ipv4Builder::new(protocol, [192, 168, 1, 10], [192, 0, 2, 1]);
    ethernet(0x0800, &ip.build(payload))
}

#[test]
fn every_message_is_short_and_translated() {
    for data in tunnel_frames() {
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
fn wireguard_steps() {
    let expected = [
        (1, 148, "Opens a WireGuard tunnel"),
        (2, 92, "Accepts the WireGuard tunnel"),
        (3, 64, "Asks to prove the address first"),
        (4, 32, "Keeps the WireGuard tunnel open"),
        (4, 128, "Encrypted data in a WireGuard tunnel"),
    ];
    for (kind, len, text) in expected {
        let data = over(17, &udp(50000, 51820, &wireguard(kind, len)));
        let (short, long) = explain(&data, Lang::En);
        assert_eq!(short, text);
        assert!(long.starts_with("192.168.1.10 ") && long.contains("192.0.2.1"), "{long}");
    }
}

/// What a tunnel carries matters more than the tunnel.
#[test]
fn the_packet_carried_is_explained() {
    let inner = Ipv4Builder::new(17, [10, 0, 0, 1], [10, 0, 0, 2]).build(&udp(1, 2, b"abc"));
    let frame = ethernet(0x0800, &inner);
    let vxlan_packet = over(17, &udp(50000, 4789, &vxlan(42, &frame)));
    for data in [over(47, &gre(0x0800, true, &inner)), vxlan_packet] {
        let (short, long) = explain(&data, Lang::En);
        assert_eq!(short, "Sends 3 bytes");
        assert!(long.starts_with("10.0.0.1 "), "{long}");
    }
    assert_eq!(
        explain(&over(17, &udp(50000, 4789, &vxlan(42, &[]))), Lang::Fr).0,
        "Trame du réseau virtuel 42"
    );
    assert_eq!(
        explain(&over(47, &gre(0x880B, false, &[1])), Lang::Fr).0,
        "Paquet dans un tunnel GRE"
    );
}
