//! Sentences for the fixtures, with the base dissectors, and for special cases built with stand-ins.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

use octetry_core::{
    ByteRange, Detail, Dissection, DissectionContext, Dissector, Engine, FieldKind, FieldSpec,
    Input, LayerView, Next, ProtocolId, ProtocolSpec, RegistryBuilder, ResourceLimits, Route, Stop,
    StoredValue,
};
use octetry_explain::{Lang, summary};
use octetry_protocols::{ethernet::Ethernet, ipv4::Ipv4, tcp::Tcp, udp::Udp};
use octetry_testkit::{Ipv4Builder, ethernet, fixtures, packet, tcp, udp};
use std::fmt;

const CLIENT: [u8; 4] = [192, 168, 1, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];

/// Only the four base protocols, so that adding a dissector changes no sentence here.
fn base() -> RegistryBuilder {
    let mut builder = RegistryBuilder::default();
    builder.register(&Ethernet, &[Route::LinkType(1)]).unwrap();
    builder.register(&Ipv4, &[Route::EtherType(0x0800)]).unwrap();
    builder.register(&Tcp, &[Route::IpProtocol(6)]).unwrap();
    builder.register(&Udp, &[Route::IpProtocol(17)]).unwrap();
    builder
}

fn explain(builder: RegistryBuilder, data: &[u8], original_len: u32, link: u16) -> [String; 2] {
    explain_in([Lang::En, Lang::Fr], builder, data, original_len, link)
}

fn explain_in<const N: usize>(
    langs: [Lang; N],
    builder: RegistryBuilder,
    data: &[u8],
    original_len: u32,
    link: u16,
) -> [String; N] {
    let engine = Engine::new(builder.build(), ResourceLimits::default());
    let mut out = Dissection::default();
    let view = engine.dissect(packet(data, original_len, link), Detail::Fields, &mut out);
    langs.map(|lang| summary(view, lang))
}

fn frame(data: &[u8]) -> [String; 2] {
    explain(base(), data, u32::try_from(data.len()).unwrap(), 1)
}

/// Compares with expected texts, whose French is typed with ordinary spaces.
#[track_caller]
fn expect(actual: &[String; 2], en: &str, fr: &str) {
    assert_eq!(actual[0], en);
    assert_eq!(actual[1].replace('\u{a0}', " "), fr);
    for wrong in [" :", " ;", " ?", " !", " »", "« "] {
        assert!(!actual[1].contains(wrong), "ordinary space in {}", actual[1]);
    }
}

/// Explains every record of a little-endian fixture.
fn fixture(name: &str) -> Vec<[String; 2]> {
    let (_, file) = fixtures().into_iter().find(|(n, _)| *n == name).unwrap();
    let word = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let link = u16::try_from(word(20)).unwrap();
    let mut at = 24;
    let mut texts = Vec::new();
    while at < file.len() {
        let len = usize::try_from(word(at + 8)).unwrap();
        texts.push(explain(base(), &file[at + 16..at + 16 + len], word(at + 12), link));
        at += 16 + len;
    }
    texts
}

#[test]
fn sample_conversation() {
    let expected = [
        (
            "192.168.1.10 sends 32 bytes of data over UDP to 1.1.1.1 on port 53. Port 53 is usually used for DNS, but the number alone does not prove it.",
            "192.168.1.10 envoie 32 octets de données en UDP à 1.1.1.1 sur le port 53. Le port 53 est habituellement utilisé pour DNS, mais le numéro seul ne le prouve pas.",
        ),
        (
            "1.1.1.1 sends 100 bytes of data over UDP to 192.168.1.10 from port 53. Port 53 is usually used for DNS, but the number alone does not prove it.",
            "1.1.1.1 envoie 100 octets de données en UDP à 192.168.1.10 depuis le port 53. Le port 53 est habituellement utilisé pour DNS, mais le numéro seul ne le prouve pas.",
        ),
        (
            "192.168.1.10 asks to open a connection to 93.184.216.34 on port 443 (HTTPS).",
            "192.168.1.10 demande à ouvrir une connexion vers 93.184.216.34 sur le port 443 (HTTPS).",
        ),
        (
            "93.184.216.34 accepts the connection requested by 192.168.1.10 on port 443 (HTTPS).",
            "93.184.216.34 accepte la connexion demandée par 192.168.1.10 sur le port 443 (HTTPS).",
        ),
        (
            "192.168.1.10 confirms to 93.184.216.34 what it has received so far. This packet carries no data.",
            "192.168.1.10 confirme à 93.184.216.34 ce qu'il a reçu jusqu'ici. Ce paquet ne transporte pas de données.",
        ),
        (
            "192.168.1.10 sends 7 bytes of data over TCP to 93.184.216.34 on port 443. Port 443 is usually used for HTTPS, but the number alone does not prove it.",
            "192.168.1.10 envoie 7 octets de données en TCP à 93.184.216.34 sur le port 443. Le port 443 est habituellement utilisé pour HTTPS, mais le numéro seul ne le prouve pas.",
        ),
    ];
    let texts = fixture("sample.pcap");
    assert_eq!(texts.len(), expected.len());
    for (actual, (en, fr)) in texts.iter().zip(expected) {
        expect(actual, en, fr);
    }
}

const DNS_UNSIZED: (&str, &str) = (
    "192.168.1.10 sends data over UDP to 1.1.1.1 on port 53. Port 53 is usually used for DNS, but the number alone does not prove it.",
    "192.168.1.10 envoie des données en UDP à 1.1.1.1 sur le port 53. Le port 53 est habituellement utilisé pour DNS, mais le numéro seul ne le prouve pas.",
);
const SYN: (&str, &str) = (
    "192.168.1.10 asks to open a connection to 93.184.216.34 on port 443 (HTTPS).",
    "192.168.1.10 demande à ouvrir une connexion vers 93.184.216.34 sur le port 443 (HTTPS).",
);
const NO_ADDRESSES: (&str, &str) = (
    "The addresses of this IPv4 packet could not be read, so octetry cannot say who sends it to whom.",
    "Les adresses de ce paquet IPv4 n'ont pas pu être lues, donc octetry ne peut pas dire qui l'envoie à qui.",
);
const NO_MAC: (&str, &str) = (
    "The addresses of this Ethernet frame could not be read.",
    "Les adresses de cette trame Ethernet n'ont pas pu être lues.",
);

#[test]
fn damaged_packets_get_only_what_was_read() {
    let texts = fixture("malformed.pcap");
    let udp_only = (
        "192.168.1.10 sends an IPv4 packet to 1.1.1.1. Announced content: UDP.",
        "192.168.1.10 envoie un paquet IPv4 à 1.1.1.1. Contenu annoncé : UDP.",
    );
    let sized = (
        "192.168.1.10 sends 32 bytes of data over UDP to 1.1.1.1 on port 53. Port 53 is usually used for DNS, but the number alone does not prove it.",
        "192.168.1.10 envoie 32 octets de données en UDP à 1.1.1.1 sur le port 53. Le port 53 est habituellement utilisé pour DNS, mais le numéro seul ne le prouve pas.",
    );
    // Wrong version, short IHL, long total length, short UDP length, short TCP offset,
    // wrong checksum, cut Ethernet header, valid SYN.
    let expected = [NO_ADDRESSES, udp_only, sized, DNS_UNSIZED, SYN, SYN, NO_MAC, SYN];
    assert_eq!(texts.len(), expected.len());
    for (actual, (en, fr)) in texts.iter().zip(expected) {
        expect(actual, en, fr);
    }
}

#[test]
fn cut_captures_and_unknown_link_types() {
    let texts = fixture("snaplen.pcap");
    let partial = (
        "192.168.1.10 sends a TCP segment to 93.184.216.34, but too little of it was read to say what it does.",
        "192.168.1.10 envoie un segment TCP à 93.184.216.34, mais trop peu a été lu pour dire à quoi il sert.",
    );
    let (en, fr) = partial;
    expect(&texts[1], en, fr);
    expect(&texts[2], NO_ADDRESSES.0, NO_ADDRESSES.1);
    expect(&texts[3], NO_MAC.0, NO_MAC.1);
    assert!(texts[0][0].starts_with("192.168.1.10 sends 32 bytes of data over UDP to 1.1.1.1"));
    expect(
        &fixture("unsupported_link_type.pcap")[0],
        "octetry could not decode the start of this packet, so it cannot say what it does.",
        "octetry n'a pas pu décoder le début de ce paquet et ne peut donc pas dire à quoi il sert.",
    );
}

#[test]
fn fragments() {
    let texts = fixture("fragments.pcap");
    expect(
        &texts[0],
        "192.168.1.10 sends 1000 bytes of data over UDP to 93.184.216.34 on port 5000. This is only the first fragment of the packet.",
        "192.168.1.10 envoie 1000 octets de données en UDP à 93.184.216.34 sur le port 5000. Ce n'est que le premier fragment du paquet.",
    );
    expect(
        &texts[1],
        "192.168.1.10 sends 93.184.216.34 a piece of a larger packet that was split into fragments (offset 504). Its content can only be understood with the first fragment.",
        "192.168.1.10 envoie à 93.184.216.34 un morceau d'un paquet plus grand, découpé en fragments (position 504). Son contenu ne se comprend qu'avec le premier fragment.",
    );
}

#[test]
fn tcp_flags() {
    let segment = |flags, payload: &[u8]| {
        let segment = tcp(50000, 22, flags, &[], payload);
        frame(&ethernet(0x0800, &Ipv4Builder::new(6, CLIENT, SERVER).build(&segment)))
    };
    for flags in [0x04, 0x14] {
        expect(
            &segment(flags, &[]),
            "192.168.1.10 abruptly closes the connection with 93.184.216.34 (reset). This is also the normal answer when nothing listens on the port.",
            "192.168.1.10 ferme brutalement la connexion avec 93.184.216.34 (reset). C'est aussi la réponse normale quand aucun programme n'écoute sur le port.",
        );
    }
    expect(
        &segment(0x11, &[]),
        "192.168.1.10 has finished sending data to 93.184.216.34 and starts closing its side of the connection.",
        "192.168.1.10 a fini d'envoyer des données à 93.184.216.34 et commence à fermer la connexion de son côté.",
    );
    for flags in [0x00, 0x01, 0x03, 0x06, 0x05, 0x08, 0x29] {
        expect(
            &segment(flags, &[]),
            "192.168.1.10 sends 93.184.216.34 a TCP segment with an unusual combination of flags. Ordinary exchanges do not use it; a test tool or faulty equipment can produce it.",
            "192.168.1.10 envoie à 93.184.216.34 un segment TCP avec une combinaison de drapeaux inhabituelle. Les échanges ordinaires ne l'utilisent pas ; un outil de test ou un équipement défectueux peut la produire.",
        );
    }
    assert!(segment(0x18, b"x")[0].contains(" sends 1 byte of data over TCP "));
    assert!(segment(0x18, b"x")[1].contains(" envoie 1 octet de données en TCP "));
}

#[test]
fn frames_without_a_known_content() {
    let mut data = ethernet(0x888e, &[0; 4]);
    expect(
        &frame(&data),
        "02:00:00:00:00:01 sends an Ethernet frame to 02:00:00:00:00:02. Announced content: 802.1X.",
        "02:00:00:00:00:01 envoie une trame Ethernet à 02:00:00:00:00:02. Contenu annoncé : 802.1X.",
    );
    data[..6].fill(0xFF);
    data[12..14].copy_from_slice(&[0x12, 0x34]);
    expect(
        &frame(&data),
        "02:00:00:00:00:01 sends an Ethernet frame to every device on the local network. Announced content: protocol 0x1234.",
        "02:00:00:00:00:01 envoie une trame Ethernet à toutes les machines du réseau local. Contenu annoncé : protocole 0x1234.",
    );
    expect(
        &frame(&ethernet(0x0800, &Ipv4Builder::new(17, CLIENT, SERVER).build(&udp(1, 2, &[])))),
        "192.168.1.10 sends an empty UDP datagram to 93.184.216.34.",
        "192.168.1.10 envoie un datagramme UDP vide à 93.184.216.34.",
    );
}

#[test]
fn without_fields_the_text_stays_general() {
    let engine = Engine::new(base().build(), ResourceLimits::default());
    let segment = tcp(50000, 443, 0x02, &[], &[]);
    let data = ethernet(0x0800, &Ipv4Builder::new(6, CLIENT, SERVER).build(&segment));
    let mut out = Dissection::default();
    let len = u32::try_from(data.len()).unwrap();
    let view = engine.dissect(packet(&data, len, 1), Detail::Layers, &mut out);
    assert_eq!(
        summary(view, Lang::En),
        "192.168.1.10 sends a TCP segment to 93.184.216.34, but too little of it was read to say what it does."
    );
}

/// Value emitted by a stand-in dissector.
#[derive(Clone, Copy)]
enum V {
    N(u64),
    B(bool),
    Ip6(&'static str),
    /// Text read from the payload.
    Text(&'static str),
}
use V::{B, Ip6, N, Text};

/// Emits fixed fields under the names that a real dissector would use.
struct StandIn {
    protocol: &'static ProtocolSpec,
    values: &'static [(&'static str, V)],
    next: Option<Route>,
}

impl Dissector for StandIn {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(self.protocol)
    }
    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        for (spec, (_, value)) in self.protocol.fields.iter().zip(self.values) {
            let mut range = ByteRange::at(input.offset(), 0);
            let stored = match *value {
                N(v) => StoredValue::Unsigned(v),
                B(v) => StoredValue::Bool(v),
                Ip6(v) => StoredValue::Ipv6(v.parse().unwrap()),
                Text(v) => {
                    range = cx.take(&mut input, u32::try_from(v.len()).unwrap())?.1;
                    StoredValue::Text(range)
                }
            };
            cx.add(spec, stored, range);
        }
        Ok(self.next.map_or(Next::Done, |route| Next::Protocol(route, input)))
    }
    fn write_info(&self, _: LayerView<'_>, _: &mut dyn fmt::Write) -> fmt::Result {
        Ok(())
    }
}

fn stand_in(
    protocol: &'static str,
    values: &'static [(&'static str, V)],
    next: Option<Route>,
) -> &'static dyn Dissector {
    let field = |name| &*Box::leak(Box::new(FieldSpec::new(name, "", FieldKind::Group)));
    let fields: Vec<_> = values.iter().map(|(name, _)| field(name)).collect();
    let spec = Box::leak(Box::new(ProtocolSpec {
        root: FieldSpec::new(protocol, "", FieldKind::Protocol),
        short_name: protocol,
        fields: Vec::leak(fields),
    }));
    Box::leak(Box::new(StandIn { protocol: spec, values, next }))
}

fn text_of(values: &[(&str, V)]) -> Vec<u8> {
    values.iter().fold(Vec::new(), |mut bytes, (_, value)| {
        if let Text(text) = value {
            bytes.extend(text.as_bytes());
        }
        bytes
    })
}

/// `protocol` directly over IPv4.
fn over_ip(protocol: &'static str, values: &'static [(&'static str, V)]) -> [String; 2] {
    let mut builder = base();
    builder.register(stand_in(protocol, values, None), &[Route::IpProtocol(200)]).unwrap();
    let data = ethernet(0x0800, &Ipv4Builder::new(200, CLIENT, SERVER).build(&text_of(values)));
    explain(builder, &data, u32::try_from(data.len()).unwrap(), 1)
}

#[test]
fn icmp() {
    expect(
        &over_ip("icmp", &[("icmp.type", N(8)), ("icmp.code", N(0))]),
        "192.168.1.10 sends a ping to 93.184.216.34 to see whether it answers.",
        "192.168.1.10 envoie un ping à 93.184.216.34 pour voir s'il répond.",
    );
    expect(
        &over_ip("icmp", &[("icmp.type", N(0))]),
        "192.168.1.10 answers a ping from 93.184.216.34.",
        "192.168.1.10 répond à un ping envoyé par 93.184.216.34.",
    );
    expect(
        &over_ip("icmp", &[("icmp.type", N(3)), ("icmp.code", N(3))]),
        "192.168.1.10 tells 93.184.216.34 that one of its packets could not be delivered: nothing listens on that port.",
        "192.168.1.10 signale à 93.184.216.34 qu'un de ses paquets n'a pas pu être remis : aucun programme n'écoute sur ce port.",
    );
    expect(
        &over_ip("icmpv6", &[("icmpv6.type", N(134))]),
        "The router 192.168.1.10 announces the settings of the local network (ICMPv6).",
        "Le routeur 192.168.1.10 annonce les réglages du réseau local (ICMPv6).",
    );
    expect(
        &over_ip(
            "icmpv6",
            &[("icmpv6.type", N(135)), ("icmpv6.nd.ns.target_address", Ip6("fe80::1"))],
        ),
        "192.168.1.10 asks which device on the local network has the address fe80::1 (ICMPv6).",
        "192.168.1.10 demande quelle machine du réseau local possède l'adresse fe80::1 (ICMPv6).",
    );
}

/// The packet quoted by an ICMP error may be dissected as further layers.
#[test]
fn packet_quoted_by_an_icmp_error_is_not_described() {
    let mut builder = base();
    let icmp = stand_in(
        "icmp",
        &[("icmp.type", N(11)), ("icmp.code", N(0))],
        Some(Route::EtherType(0x0800)),
    );
    builder.register(icmp, &[Route::IpProtocol(1)]).unwrap();
    let quoted = Ipv4Builder::new(6, CLIENT, SERVER).build(&tcp(1, 2, 2, &[], &[]));
    let data = ethernet(0x0800, &Ipv4Builder::new(1, [10, 0, 0, 1], CLIENT).build(&quoted));
    expect(
        &explain(builder, &data, u32::try_from(data.len()).unwrap(), 1),
        "10.0.0.1 tells 192.168.1.10 that one of its packets crossed too many routers and was dropped. Tools such as traceroute do this on purpose to list the routers on the path.",
        "10.0.0.1 signale à 192.168.1.10 qu'un de ses paquets a traversé trop de routeurs et a été supprimé. Des outils comme traceroute le font exprès pour lister les routeurs du chemin.",
    );
}

#[test]
fn quic() {
    expect(
        &over_ip("quic", &[("quic.version", N(1)), ("quic.long.packet_type", N(0))]),
        "192.168.1.10 is setting up an encrypted connection with 93.184.216.34 (QUIC).",
        "192.168.1.10 établit une connexion chiffrée avec 93.184.216.34 (QUIC).",
    );
}

#[test]
fn text_from_the_network_is_shortened_and_cleaned() {
    let texts = over_ip(
        "http",
        &[("http.request.method", Text("A\u{202e}B\n\u{200b}")), ("http.host", Text(""))],
    );
    assert!(texts[0].contains("request \"A\u{fffd}B\u{fffd}\u{fffd}\" to"), "{}", texts[0]);
    const LONG: &str = "éééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééé";
    let texts = over_ip("http", &[("http.request.method", Text(LONG))]);
    assert_eq!(texts[0].matches('é').count(), 80);
    assert!(texts[0].contains("é…\""), "{}", texts[0]);
}

#[test]
fn ipv6_fragments_are_recognized_from_their_extension_header() {
    let values: &'static [(&'static str, V)] =
        &[("ipv6.fraghdr.offset", N(1448)), ("ipv6.fraghdr.more", B(false))];
    let texts = over_ip("ipv6.fraghdr", values);
    assert!(texts[0].contains("a piece of a larger packet"), "{}", texts[0]);
    let texts = over_ip("ipv6.fraghdr", &[("ipv6.fraghdr.offset", N(0))]);
    assert!(texts[0].contains("sends an IPv4 packet"), "{}", texts[0]);
}

#[test]
fn a_recognized_layer_without_a_sentence_is_named() {
    let mut builder = RegistryBuilder::default();
    builder.register(stand_in("sll", &[], None), &[Route::LinkType(113)]).unwrap();
    expect(
        &explain(builder, &[], 0, 113),
        "octetry recognized sll in this packet, but not enough to say what it does.",
        "octetry a reconnu sll dans ce paquet, mais pas assez pour dire à quoi il sert.",
    );
}

/// An unknown or unreadable upper layer falls back to the layer below.
#[test]
fn layers_with_nothing_to_say_are_skipped() {
    for protocol in ["dns", "dhcp", "http", "tls", "something"] {
        expect(
            &over_ip(protocol, &[]),
            "192.168.1.10 sends an IPv4 packet to 93.184.216.34.",
            "192.168.1.10 envoie un paquet IPv4 à 93.184.216.34.",
        );
    }
}

#[test]
fn spanish_german_and_russian() {
    let ip = |protocol, content: &[u8]| {
        ethernet(0x0800, &Ipv4Builder::new(protocol, CLIENT, SERVER).build(content))
    };
    let http: &'static [(&'static str, V)] =
        &[("http.request.method", Text("GET")), ("http.host", Text("example.com"))];
    let cases = [
        (
            ip(6, &tcp(50000, 443, 0x02, &[], &[])),
            [
                "192.168.1.10 pide abrir una conexión con 93.184.216.34 en el puerto 443 (HTTPS).",
                "192.168.1.10 bittet 93.184.216.34 um eine Verbindung auf Port 443 (HTTPS).",
                "192.168.1.10 просит 93.184.216.34 открыть соединение на порту 443 (HTTPS).",
            ],
        ),
        (
            ip(6, &tcp(443, 50000, 0x12, &[], &[])),
            [
                "192.168.1.10 acepta la conexión solicitada por 93.184.216.34 en el puerto 443 (HTTPS).",
                "192.168.1.10 nimmt die Verbindung auf Port 443 (HTTPS) an, die 93.184.216.34 angefordert hat.",
                "192.168.1.10 принимает соединение на порту 443 (HTTPS), которое запросил 93.184.216.34.",
            ],
        ),
        (
            ip(17, &udp(50000, 53, &[0; 32])),
            [
                "192.168.1.10 envía 32 bytes de datos por UDP a 93.184.216.34 en el puerto 53. El puerto 53 se usa habitualmente para DNS, pero el número por sí solo no lo demuestra.",
                "192.168.1.10 sendet 32 Byte Daten über UDP an 93.184.216.34, Port 53. Port 53 wird normalerweise für DNS verwendet, aber die Nummer allein beweist das nicht.",
                "192.168.1.10 отправляет 32 байта данных по UDP на 93.184.216.34, порт 53. Порт 53 обычно используется для DNS, но сам по себе номер этого не доказывает.",
            ],
        ),
        (
            ip(6, &tcp(50000, 22, 0x04, &[], &[])),
            [
                "192.168.1.10 cierra bruscamente la conexión con 93.184.216.34 (reset). También es la respuesta normal cuando ningún programa escucha en el puerto.",
                "192.168.1.10 bricht die Verbindung abrupt ab und meldet das an 93.184.216.34 (Reset). Das ist auch die normale Antwort, wenn kein Programm auf dem Port lauscht.",
                "192.168.1.10 резко разрывает соединение и отправляет на 93.184.216.34 сигнал сброса (reset). Это также обычный ответ, когда порт не слушает ни одна программа.",
            ],
        ),
        (
            ethernet(0x888e, &[0; 4]),
            [
                "02:00:00:00:00:01 envía una trama Ethernet a 02:00:00:00:00:02. Contenido anunciado: 802.1X.",
                "02:00:00:00:00:01 sendet einen Ethernet-Frame an 02:00:00:00:00:02. Angekündigter Inhalt: 802.1X.",
                "02:00:00:00:00:01 отправляет кадр Ethernet на 02:00:00:00:00:02. Заявленное содержимое: 802.1X.",
            ],
        ),
        (
            ip(200, &text_of(http)),
            [
                "192.168.1.10 envía la petición web «GET» a 93.184.216.34 en el sitio «example.com» (HTTP).",
                "192.168.1.10 sendet die Webanfrage „GET“ an 93.184.216.34 für die Website „example.com“ (HTTP).",
                "192.168.1.10 отправляет на 93.184.216.34 веб-запрос «GET» для сайта «example.com» (HTTP).",
            ],
        ),
    ];
    for (data, expected) in cases {
        let mut builder = base();
        builder.register(stand_in("http", http, None), &[Route::IpProtocol(200)]).unwrap();
        let len = u32::try_from(data.len()).unwrap();
        assert_eq!(explain_in([Lang::Es, Lang::De, Lang::Ru], builder, &data, len, 1), expected);
    }
}
