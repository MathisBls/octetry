//! Coverage and wording of the field, protocol, port and problem texts.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, Input, LayerView, Next,
    ProtocolId, ProtocolSpec, RegistryBuilder, Route, Stop,
};
use octetry_explain::{
    Lang, Transport, diagnostic_help, diagnostic_title, field_help, missing_help, port_name,
    protocol_help,
};
use octetry_protocols::default_registry;
use std::fmt;

/// Fails when a dissector is added without the texts that go with it.
#[test]
fn every_registered_field_has_help_in_every_language() {
    let registry = default_registry().unwrap();
    for lang in Lang::ALL {
        assert_eq!(missing_help(&registry, lang), Vec::<&str>::new(), "{lang:?}");
        for spec in registry.fields() {
            assert!(!field_help(spec.name, lang).unwrap().is_empty());
            for alias in spec.aliases {
                assert!(field_help(alias, lang).is_some(), "alias {alias}");
            }
            if spec.kind == FieldKind::Protocol {
                assert!(protocol_help(spec.name, lang).is_some(), "protocol {}", spec.name);
            }
        }
    }
}

#[test]
fn missing_help_lists_each_unknown_name_once() {
    static KNOWN: FieldSpec = FieldSpec::new("tcp.seq", "", FieldKind::Bytes);
    static FIRST: FieldSpec = FieldSpec::new("new.field", "", FieldKind::Bytes);
    static SECOND: FieldSpec = FieldSpec::new("new.field", "", FieldKind::Bytes);
    static NEW: ProtocolSpec = ProtocolSpec {
        root: FieldSpec::new("new", "", FieldKind::Protocol),
        short_name: "New",
        fields: &[&KNOWN, &FIRST, &SECOND],
    };
    struct New;
    impl Dissector for New {
        fn protocol(&self) -> ProtocolId {
            ProtocolId::of(&NEW)
        }
        fn dissect<'a>(
            &self,
            _: Input<'a>,
            _: &mut DissectionContext<'_>,
        ) -> Result<Next<'a>, Stop> {
            Ok(Next::Done)
        }
        fn write_info(&self, _: LayerView<'_>, _: &mut dyn fmt::Write) -> fmt::Result {
            Ok(())
        }
    }
    let mut builder = RegistryBuilder::default();
    builder.register(&New, &[Route::LinkType(1)]).unwrap();
    assert_eq!(missing_help(&builder.build(), Lang::En), ["new", "new.field"]);
}

#[test]
fn ports() {
    assert_eq!(port_name(Transport::Tcp, 443), Some("HTTPS"));
    assert_eq!(port_name(Transport::Udp, 443), Some("HTTP/3"));
    assert_eq!(port_name(Transport::Tcp, 9418), Some("Git"));
    assert_eq!(port_name(Transport::Udp, 6081), Some("Geneve"));
    assert_eq!(port_name(Transport::Tcp, 53123), None);
}

fn assert_all_different(texts: &[String; 5]) {
    for (i, text) in texts.iter().enumerate() {
        assert!(!texts[..i].contains(text), "not translated: {text}");
    }
}

/// Texts of `Anomaly` in the dissectors and the engine.
const ANOMALIES: [&str; 16] = [
    "total length is zero, using the frame length",
    "payload length is zero, using the frame length",
    "reserved IPv4 flag is set",
    "reserved TCP bits are set",
    "routing header type 0 is deprecated",
    "window scale is above 14, receivers use 14",
    "no checksum, which IPv6 allows only for tunnels",
    "VLAN ID 4095 is reserved",
    "unsupported address family",
    "DHCP options without an end marker",
    "no DHCP magic cookie: plain BOOTP",
    "QUIC fixed bit is clear",
    "data after the DNS message",
    "folded HTTP header line",
    "unused bytes at the end of a structure",
    "captured length exceeds original length",
];

/// Texts of `Malformed` in the dissectors.
const MALFORMED: [&str; 9] = [
    "management address without address family",
    "values 1501 to 1535 are neither a length nor an EtherType",
    "neighbor discovery option has a length of zero",
    "prefix length is above 128 bits",
    "route option has no pointer",
    "route option does not hold a whole number of addresses",
    "timestamp option is too short for its flag",
    "last option has no length byte",
    "SACK option does not hold a whole number of blocks",
];

/// Names of lengths in `LengthOutOfRange`, some of which go through `RawOption::exact`.
const LENGTHS: [&str; 11] = [
    "header length",
    "total length",
    "payload length",
    "datagram length",
    "option length",
    "option data length",
    "MSS option length",
    "window scale option length",
    "SACK permitted option length",
    "timestamps option length",
    "router alert option length",
];

/// A text added to a dissector must be added to the lists above and translated.
#[test]
fn every_text_of_the_dissectors_is_translated() {
    let anomalies = ANOMALIES.map(|text| (text, DiagnosticKind::Anomaly(text)));
    let malformed = MALFORMED.map(|text| (text, DiagnosticKind::Malformed(text)));
    let lengths = LENGTHS
        .map(|what| (what, DiagnosticKind::LengthOutOfRange { what, declared: 3, min: 4, max: 4 }));
    for (text, kind) in anomalies.into_iter().chain(malformed).chain(lengths) {
        assert_all_different(&Lang::ALL.map(|lang| diagnostic_title(&kind, lang)));
        for lang in Lang::ALL.into_iter().filter(|lang| *lang != Lang::En) {
            assert!(!diagnostic_title(&kind, lang).contains(text), "{lang:?}: {text}");
            assert!(!diagnostic_help(&kind, lang).contains(text), "{lang:?}: {text}");
        }
    }
}

#[test]
fn every_problem_is_explained() {
    let kinds = [
        DiagnosticKind::CaptureTruncated { needed: 4, available: 1 },
        DiagnosticKind::ContinuesInFragment { needed: 4, available: 1 },
        DiagnosticKind::UnexpectedEnd { needed: 4, available: 1 },
        DiagnosticKind::InvalidLength { declared: 4, min: 20, max: 60 },
        DiagnosticKind::InvalidLength { declared: 4, min: 60, max: 20 },
        DiagnosticKind::InvalidVersion { found: 6 },
        DiagnosticKind::MalformedField,
        DiagnosticKind::InvalidChecksum { found: 0, computed: 0xBEEF },
        DiagnosticKind::UnsupportedProtocol(Route::LinkType(101)),
        DiagnosticKind::UnsupportedProtocol(Route::EtherType(0x88cc)),
        DiagnosticKind::UnsupportedProtocol(Route::IpProtocol(47)),
        DiagnosticKind::UnsupportedProtocol(Route::TcpPort(22)),
        DiagnosticKind::UnsupportedProtocol(Route::UdpPort(9)),
        DiagnosticKind::ResourceLimit,
        DiagnosticKind::Anomaly("total length is zero, using the frame length"),
        DiagnosticKind::Anomaly("reserved TCP bits are set"),
        DiagnosticKind::Anomaly("something new"),
        DiagnosticKind::InvalidLength { declared: 3, min: 4, max: 4 },
        DiagnosticKind::ContinuesInStream { needed: 4, available: 1 },
        DiagnosticKind::Malformed("something new"),
        DiagnosticKind::LengthOutOfRange { what: "header length", declared: 4, min: 20, max: 60 },
        DiagnosticKind::LengthOutOfRange { what: "header length", declared: 80, min: 20, max: 60 },
        DiagnosticKind::LengthOutOfRange { what: "header length", declared: 3, min: 4, max: 4 },
    ];
    for kind in &kinds {
        let helps = Lang::ALL.map(|lang| diagnostic_help(kind, lang));
        assert!(helps.iter().all(|help| help.ends_with('.')), "{helps:?}");
        assert_all_different(&helps);
        let titles = Lang::ALL.map(|lang| diagnostic_title(kind, lang));
        assert_eq!(titles[0], kind.to_string());
        // An unknown text stays in English.
        if !titles[0].contains("something new") {
            assert_all_different(&titles);
        }
        for wrong in [" :", " ;", " ?", " !", " »", "« "] {
            for french in [&helps[1], &titles[1]] {
                assert!(!french.contains(wrong), "ordinary space in {french}");
            }
        }
    }
    let checksum = diagnostic_help(&kinds[7], Lang::En);
    assert!(checksum.contains("0x0000") && checksum.contains("0xbeef"));
    assert!(checksum.contains("checksum offload"));
    assert!(diagnostic_help(&kinds[11], Lang::Fr).contains("le port TCP 22 (SSH)"));
    assert!(diagnostic_help(&kinds[16], Lang::Fr).contains("something new"));
}
