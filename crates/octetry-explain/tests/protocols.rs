//! `summary` and `headline` for each protocol, with the real dissectors.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_explain::{Lang, headline, summary};
use octetry_protocols::default_registry;
use octetry_testkit::{
    Ipv4Builder, arp, client_hello, dhcp, dns_message, dns_name, dns_record, ethernet, icmp, ipv6,
    packet, tcp, tls_record, udp,
};

const CLIENT: [u8; 4] = [192, 168, 1, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];
const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
/// `en`, `fr` of the headline, then of the summary.
type Expected = [&'static str; 4];

fn engine() -> Engine {
    Engine::new(default_registry().unwrap(), ResourceLimits::default())
}

/// Checks every language, and returns the English and French texts.
fn explain(engine: &Engine, data: &[u8], original_len: u32) -> [String; 4] {
    let mut out = Dissection::default();
    let view = engine.dissect(packet(data, original_len, 1), Detail::Fields, &mut out);
    for lang in Lang::ALL {
        let (short, long) = (headline(view, lang), summary(view, lang));
        assert!((4..=60).contains(&short.chars().count()), "{lang:?}: {short}");
        assert!(long.ends_with('.'), "{lang:?}: {long}");
        if lang != Lang::En {
            assert_ne!(long, summary(view, Lang::En), "{lang:?}");
        }
    }
    [
        headline(view, Lang::En),
        headline(view, Lang::Fr),
        summary(view, Lang::En),
        summary(view, Lang::Fr),
    ]
}

/// The expected French is typed with ordinary spaces.
#[track_caller]
fn expect(data: &[u8], expected: Expected) {
    let actual = explain(&engine(), data, u32::try_from(data.len()).unwrap());
    for wrong in [" :", " ;", " ?", " !", " »", "« "] {
        assert!(!actual[1].contains(wrong) && !actual[3].contains(wrong), "{actual:?}");
    }
    assert_eq!(actual.map(|text| text.replace('\u{a0}', " ")), expected);
}

fn headlines(data: &[u8]) -> [String; 2] {
    let [en, fr, ..] = explain(&engine(), data, u32::try_from(data.len()).unwrap());
    [en, fr.replace('\u{a0}', " ")]
}

fn over_udp(ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let datagram = udp(ports.0, ports.1, payload);
    ethernet(0x0800, &Ipv4Builder::new(17, SERVER, CLIENT).build(&datagram))
}

fn over_tcp(flags: u16, ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let segment = tcp(ports.0, ports.1, flags, &[], payload);
    ethernet(0x0800, &Ipv4Builder::new(6, CLIENT, SERVER).build(&segment))
}

#[test]
fn headlines_in_the_other_languages() {
    let engine = engine();
    let check = |data: &[u8], expected: [&str; 3]| {
        let mut out = Dissection::default();
        let len = u32::try_from(data.len()).unwrap();
        let view = engine.dissect(packet(data, len, 1), Detail::Fields, &mut out);
        assert_eq!([Lang::Es, Lang::De, Lang::Ru].map(|lang| headline(view, lang)), expected);
    };
    check(
        &over_tcp(0x18, (50000, 9), &[0; 1300]),
        ["Envía 1\u{a0}300 bytes", "Sendet 1.300 Byte", "Отправляет 1\u{a0}300 байт"],
    );
    check(
        &ethernet(0x0806, &arp(1, (MAC, CLIENT), ([0; 6], [192, 168, 1, 1]))),
        ["¿Quién tiene 192.168.1.1?", "Wer hat 192.168.1.1?", "У кого адрес 192.168.1.1?"],
    );
    check(
        &dns(0x0100, "www.example.com", 1, [&[]; 3]),
        [
            "Pide la dirección de www.example.com",
            "Fragt nach der Adresse von www.example.com",
            "Запрашивает адрес www.example.com",
        ],
    );
}

#[test]
fn demo_capture() {
    let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/demo.pcap"));
    let file = file.unwrap();
    let word = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let engine = engine();
    let (mut at, mut texts) = (24, Vec::new());
    while at < file.len() {
        let len = usize::try_from(word(at + 8)).unwrap();
        let [en, fr, ..] = explain(&engine, &file[at + 16..at + 16 + len], word(at + 12));
        let fr = fr.replace('\u{a0}', " ");
        texts.push((en, fr));
        at += 16 + len;
    }
    for (number, en, fr) in [
        (1, "Looks for a DHCP server", "Cherche un serveur DHCP"),
        (2, "Offers an address", "Propose une adresse"),
        (3, "Asks to use the address 192.168.1.10", "Demande l'adresse 192.168.1.10"),
        (5, "Who has 192.168.1.1?", "Qui a 192.168.1.1 ?"),
        (6, "192.168.1.1 is at 02:00:00:00:00:02", "192.168.1.1 est à l'adresse 02:00:00:00:00:02"),
        (7, "Looks for routers", "Cherche les routeurs"),
        (8, "Asks for the address of www.example.com", "Demande l'adresse de www.example.com"),
        (9, "www.example.com is at 203.0.113.80", "www.example.com est à l'adresse 203.0.113.80"),
        (10, "Opens a connection", "Ouvre une connexion"),
        (11, "Accepts the connection", "Accepte la connexion"),
        (12, "Confirms receipt", "Confirme la réception"),
        (13, "Requests / with GET", "Demande / avec GET"),
        (15, "Answers 200 OK", "Répond 200 OK"),
        (17, "Sends 1,460 bytes", "Envoie 1 460 octets"),
        (24, "Ends its side of the connection", "Termine son côté de la connexion"),
        (
            32,
            "Starts an encrypted session with docs.example.org",
            "Ouvre une session chiffrée avec docs.example.org",
        ),
        (36, "Sends encrypted data", "Envoie des données chiffrées"),
        (58, "Refuses or cuts the connection", "Refuse ou coupe la connexion"),
        (60, "wiki.example.invalid does not exist", "wiki.example.invalid n'existe pas"),
        (61, "Sends data", "Envoie des données"),
        (62, "Sends 11 bytes", "Envoie 11 octets"),
        (63, "Ping", "Ping"),
        (64, "Ping reply", "Réponse au ping"),
    ] {
        let (actual_en, actual_fr) = &texts[number - 1];
        assert_eq!((actual_en.as_str(), actual_fr.as_str()), (en, fr), "packet {number}");
    }
}

#[test]
fn arp_messages() {
    let arp = |operation, sender: [u8; 4], target: [u8; 4]| {
        ethernet(0x0806, &arp(operation, (MAC, sender), ([0; 6], target)))
    };
    expect(
        &arp(1, CLIENT, [192, 168, 1, 1]),
        [
            "Who has 192.168.1.1?",
            "Qui a 192.168.1.1 ?",
            "192.168.1.10 asks which device on the local network has the address 192.168.1.1 (ARP).",
            "192.168.1.10 demande quelle machine du réseau local possède l'adresse 192.168.1.1 (ARP).",
        ],
    );
    expect(
        &arp(2, CLIENT, [192, 168, 1, 1]),
        [
            "192.168.1.10 is at 02:00:00:00:00:01",
            "192.168.1.10 est à l'adresse 02:00:00:00:00:01",
            "192.168.1.10 answers 192.168.1.1 that its MAC address is 02:00:00:00:00:01 (ARP).",
            "192.168.1.10 répond à 192.168.1.1 que son adresse MAC est 02:00:00:00:00:01 (ARP).",
        ],
    );
    expect(
        &arp(1, [0; 4], CLIENT),
        [
            "Checks that 192.168.1.10 is free",
            "Vérifie que 192.168.1.10 est libre",
            "The device 02:00:00:00:00:01 checks whether the address 192.168.1.10 is already in use on the local network (ARP).",
            "La machine 02:00:00:00:00:01 vérifie si l'adresse 192.168.1.10 est déjà utilisée sur le réseau local (ARP).",
        ],
    );
    expect(
        &arp(1, CLIENT, CLIENT),
        [
            "Announces its address 192.168.1.10",
            "Annonce son adresse 192.168.1.10",
            "The device 02:00:00:00:00:01 announces to the local network that it uses the address 192.168.1.10 (ARP).",
            "La machine 02:00:00:00:00:01 annonce au réseau local qu'elle utilise l'adresse 192.168.1.10 (ARP).",
        ],
    );
}

#[test]
fn icmp_messages() {
    let v4 = |kind, code| {
        let message = icmp(true, kind, code, [0, 1, 0, 1], b"");
        ethernet(0x0800, &Ipv4Builder::new(1, CLIENT, SERVER).build(&message))
    };
    expect(
        &v4(8, 0),
        [
            "Ping",
            "Ping",
            "192.168.1.10 sends a ping to 93.184.216.34 to see whether it answers.",
            "192.168.1.10 envoie un ping à 93.184.216.34 pour voir s'il répond.",
        ],
    );
    expect(
        &v4(0, 0),
        [
            "Ping reply",
            "Réponse au ping",
            "192.168.1.10 answers a ping from 93.184.216.34.",
            "192.168.1.10 répond à un ping envoyé par 93.184.216.34.",
        ],
    );
    expect(
        &v4(3, 3),
        [
            "Not delivered: nothing listens on that port",
            "Non remis : aucun programme n'écoute sur ce port",
            "192.168.1.10 tells 93.184.216.34 that one of its packets could not be delivered: nothing listens on that port.",
            "192.168.1.10 signale à 93.184.216.34 qu'un de ses paquets n'a pas pu être remis : aucun programme n'écoute sur ce port.",
        ],
    );
    // The longest reason must fit too.
    assert_eq!(
        headlines(&v4(3, 4))[1],
        "Non remis : il est trop grand et ne doit pas être découpé"
    );

    let host = |last| {
        let mut address = [0; 16];
        address[..2].copy_from_slice(&[0xfe, 0x80]);
        address[15] = last;
        address
    };
    let neighbor = |kind, source: [u8; 16]| {
        let message = icmp(false, kind, 0, [0; 4], &host(1));
        ethernet(0x86dd, &ipv6(58, source, host(9), &message))
    };
    for (kind, source, en, fr) in [
        (135, host(2), "Who has fe80::1?", "Qui a fe80::1 ?"),
        (135, [0; 16], "Checks that fe80::1 is free", "Vérifie que fe80::1 est libre"),
        (136, host(1), "Holds fe80::1", "Possède fe80::1"),
    ] {
        assert_eq!(headlines(&neighbor(kind, source)), [en, fr]);
    }
}

#[test]
fn tcp_segments() {
    for (flags, en, fr) in [
        (0x002, "Opens a connection", "Ouvre une connexion"),
        // Offers ECN.
        (0x0C2, "Opens a connection", "Ouvre une connexion"),
        (0x012, "Accepts the connection", "Accepte la connexion"),
        (0x010, "Confirms receipt", "Confirme la réception"),
        (0x011, "Ends its side of the connection", "Termine son côté de la connexion"),
        (0x004, "Refuses or cuts the connection", "Refuse ou coupe la connexion"),
        // FIN without ACK, alone or with PSH and URG.
        (0x001, "Unusual combination of flags", "Combinaison de drapeaux inhabituelle"),
        (0x029, "Unusual combination of flags", "Combinaison de drapeaux inhabituelle"),
        (0x000, "Unusual combination of flags", "Combinaison de drapeaux inhabituelle"),
    ] {
        assert_eq!(headlines(&over_tcp(flags, (50000, 9), b"")), [en, fr], "flags {flags:#x}");
    }
    let one = headlines(&over_tcp(0x18, (50000, 9), b"x"));
    assert_eq!(one, ["Sends 1 byte", "Envoie 1 octet"]);
}

fn question(name: &str, kind: u8) -> Vec<Vec<u8>> {
    vec![[dns_name(name), vec![0, kind, 0, 1]].concat()]
}

fn dns(flags: u16, name: &str, kind: u8, sections: [&[Vec<u8>]; 3]) -> Vec<u8> {
    let ports = if flags & 0x8000 == 0 { (50000, 53) } else { (53, 50000) };
    over_udp(ports, &dns_message(flags, &question(name, kind), sections))
}

#[test]
fn dns_messages() {
    expect(
        &dns(0x0100, "www.example.com", 1, [&[]; 3]),
        [
            "Asks for the address of www.example.com",
            "Demande l'adresse de www.example.com",
            "93.184.216.34 asks 192.168.1.10 for the IPv4 address of \"www.example.com\" (DNS).",
            "93.184.216.34 demande à 192.168.1.10 l'adresse IPv4 de « www.example.com » (DNS).",
        ],
    );
    let a = |last| dns_record(&dns_name("www.example.com"), 1, 1, &[192, 0, 2, last]);
    expect(
        &dns(0x8180, "www.example.com", 1, [&[a(1), a(2), a(3), a(4)], &[], &[]]),
        [
            "www.example.com is at 192.0.2.1",
            "www.example.com est à l'adresse 192.0.2.1",
            "93.184.216.34 sends 192.168.1.10 a response about \"www.example.com\" (DNS). Addresses in the response: 192.0.2.1, 192.0.2.2, 192.0.2.3, ….",
            "93.184.216.34 envoie à 192.168.1.10 une réponse au sujet de « www.example.com » (DNS). Adresses dans la réponse : 192.0.2.1, 192.0.2.2, 192.0.2.3, ….",
        ],
    );
    expect(
        &dns(0x8183, "nowhere.test", 1, [&[]; 3]),
        [
            "nowhere.test does not exist",
            "nowhere.test n'existe pas",
            "93.184.216.34 sends 192.168.1.10 a response about \"nowhere.test\" (DNS). This name does not exist.",
            "93.184.216.34 envoie à 192.168.1.10 une réponse au sujet de « nowhere.test » (DNS). Ce nom n'existe pas.",
        ],
    );
    // Truncated, without any record.
    expect(
        &dns(0x8380, "example.com", 1, [&[]; 3]),
        [
            "Answer too long, to ask again over TCP",
            "Réponse trop longue, à redemander en TCP",
            "93.184.216.34 sends 192.168.1.10 a response about \"example.com\" (DNS). It was too long to fit, so the client should ask again over TCP.",
            "93.184.216.34 envoie à 192.168.1.10 une réponse au sujet de « example.com » (DNS). Elle était trop longue pour tenir, donc le client devrait reposer la question en TCP.",
        ],
    );
    assert_eq!(
        headlines(&dns(0x8180, "example.com", 1, [&[]; 3])),
        ["No such record for example.com", "Rien de ce type pour example.com",]
    );
}

/// The high bits of the result are in the OPT record.
#[test]
fn extended_dns_results() {
    let response = |header: u16| {
        let opt = vec![0, 0, 41, 4, 0xD0, 1, 0, 0, 0, 0, 0];
        dns(0x8180 | header, "example.com", 1, [&[], &[], &[opt]])
    };
    expect(
        &response(0),
        [
            "DNS version not supported",
            "Version de DNS non prise en charge",
            "93.184.216.34 sends 192.168.1.10 a response about \"example.com\" (DNS). The server does not support the DNS extension version used (BADVERS).",
            "93.184.216.34 envoie à 192.168.1.10 une réponse au sujet de « example.com » (DNS). Le serveur ne prend pas en charge la version de l'extension DNS utilisée (BADVERS).",
        ],
    );
    expect(
        &response(7),
        [
            "Asks to retry with a new DNS cookie",
            "Demande un nouvel essai avec un autre cookie DNS",
            "93.184.216.34 sends 192.168.1.10 a response about \"example.com\" (DNS). The server asks to try again with the cookie it provides (BADCOOKIE), a normal step to check the client's address.",
            "93.184.216.34 envoie à 192.168.1.10 une réponse au sujet de « example.com » (DNS). Le serveur demande de recommencer avec le cookie qu'il fournit (BADCOOKIE), une étape normale pour vérifier l'adresse du client.",
        ],
    );
}

/// Address records outside the answers belong to other names.
#[test]
fn addresses_of_other_names_are_not_given_as_the_answer() {
    let exchange = [&[0, 10][..], &dns_name("mx.example.com")].concat();
    let mx = dns_record(&dns_name("example.com"), 15, 1, &exchange);
    let glue = dns_record(&dns_name("mx.example.com"), 1, 1, &[192, 0, 2, 9]);
    expect(
        &dns(0x8180, "example.com", 15, [&[mx], &[], &[glue]]),
        [
            "Answers about example.com",
            "Répond au sujet d'example.com",
            "93.184.216.34 sends 192.168.1.10 a response about \"example.com\" (DNS).",
            "93.184.216.34 envoie à 192.168.1.10 une réponse au sujet de « example.com » (DNS).",
        ],
    );
}

#[test]
fn dhcp_messages() {
    let message = |options: &[(u8, &[u8])], your: [u8; 4], relay: [u8; 4]| {
        let mut message = dhcp(2, options);
        message[16..20].copy_from_slice(&your);
        message[24..28].copy_from_slice(&relay);
        over_udp((67, 68), &message)
    };
    let server: (u8, &[u8]) = (54, &[172, 16, 0, 5]);
    // Sent by the relay, on behalf of the server.
    expect(
        &message(&[(53, &[2]), server], [10, 1, 0, 50], [10, 1, 0, 1]),
        [
            "Offers the address 10.1.0.50",
            "Propose l'adresse 10.1.0.50",
            "The DHCP server 172.16.0.5 offers the address 10.1.0.50 to a device. The exchange goes through the relay 10.1.0.1.",
            "Le serveur DHCP 172.16.0.5 propose l'adresse 10.1.0.50 à une machine. L'échange passe par le relais 10.1.0.1.",
        ],
    );
    expect(
        &message(&[(53, &[5]), server], [10, 1, 0, 50], [0; 4]),
        [
            "Confirms the address 10.1.0.50",
            "Confirme l'adresse 10.1.0.50",
            "The DHCP server 172.16.0.5 confirms the address 10.1.0.50 to a device.",
            "Le serveur DHCP 172.16.0.5 confirme l'adresse 10.1.0.50 à une machine.",
        ],
    );
    // Without the identifier, the source address proves nothing.
    expect(
        &message(&[(53, &[5])], [0; 4], [0; 4]),
        [
            "Sends network settings",
            "Envoie les réglages du réseau",
            "A DHCP server sends network settings to a device.",
            "Un serveur DHCP envoie des réglages réseau à une machine.",
        ],
    );
    expect(
        &message(&[(53, &[1])], [0; 4], [0; 4]),
        [
            "Looks for a DHCP server",
            "Cherche un serveur DHCP",
            "The device 02:00:00:00:00:01 looks for a DHCP server that can give it an address.",
            "La machine 02:00:00:00:00:01 cherche un serveur DHCP capable de lui donner une adresse.",
        ],
    );
}

#[test]
fn http_messages() {
    let http = |text: &str| over_tcp(0x18, (50000, 80), text.as_bytes());
    expect(
        &http("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"),
        [
            "Requests /index.html with GET",
            "Demande /index.html avec GET",
            "192.168.1.10 sends the web request \"GET\" to 93.184.216.34 for \"/index.html\" on the site \"example.com\" (HTTP).",
            "192.168.1.10 envoie la requête web « GET » à 93.184.216.34 pour « /index.html » sur le site « example.com » (HTTP).",
        ],
    );
    expect(
        &http("HTTP/1.1 404 Not Found\r\n\r\n"),
        [
            "Answers 404 Not Found",
            "Répond 404 Not Found",
            "192.168.1.10 answers a web request from 93.184.216.34 with code 404, not found (HTTP).",
            "192.168.1.10 répond à une requête web envoyée par 93.184.216.34 avec le code 404, introuvable (HTTP).",
        ],
    );
    expect(
        &http("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"),
        [
            "Switches to another protocol (101)",
            "Passe à un autre protocole (101)",
            "192.168.1.10 agrees with 93.184.216.34 to switch from HTTP to another protocol, such as WebSocket (code 101).",
            "192.168.1.10 accepte, à la demande de 93.184.216.34, de passer de HTTP à un autre protocole, comme WebSocket (code 101).",
        ],
    );
    // Only the path is cut, so the method stays visible.
    let [en, fr] = headlines(&http(&format!("GET /{} HTTP/1.1\r\n\r\n", "a".repeat(300))));
    assert_eq!((en.chars().count(), fr.chars().count()), (60, 60));
    assert!(en.starts_with("Requests /aaa") && en.ends_with("a… with GET"), "{en}");
}

#[test]
fn tls_messages() {
    let tls = |record: &[u8]| over_tcp(0x18, (50000, 443), record);
    let hello = client_hello("example.com");
    expect(
        &tls(&hello),
        [
            "Starts an encrypted session with example.com",
            "Ouvre une session chiffrée avec example.com",
            "192.168.1.10 asks 93.184.216.34 to start an encrypted session for the site \"example.com\" (TLS).",
            "192.168.1.10 demande à 93.184.216.34 d'ouvrir une session chiffrée pour le site « example.com » (TLS).",
        ],
    );
    // Turns the supported groups extension (10, of 10 bytes) into an encrypted client hello.
    let mut hidden = hello;
    let at = hidden.windows(4).position(|w| w == [0, 10, 0, 10]).unwrap();
    hidden[at..at + 2].copy_from_slice(&[0xfe, 0x0d]);
    expect(
        &tls(&hidden),
        [
            "Starts an encrypted session, announces example.com",
            "Ouvre une session chiffrée, annonce example.com",
            "192.168.1.10 asks 93.184.216.34 to start an encrypted session (TLS). It announces the name \"example.com\", but the real site may be hidden (ECH, which browsers also imitate when they hide nothing).",
            "192.168.1.10 demande à 93.184.216.34 d'ouvrir une session chiffrée (TLS). Il annonce le nom « example.com », mais le vrai site peut être masqué (ECH, que les navigateurs imitent aussi quand ils ne masquent rien).",
        ],
    );
    expect(
        &tls(&tls_record(23, &[0; 40])),
        [
            "Sends encrypted data",
            "Envoie des données chiffrées",
            "192.168.1.10 sends encrypted data to 93.184.216.34 (TLS). It cannot be read without the keys of the session.",
            "192.168.1.10 envoie des données chiffrées à 93.184.216.34 (TLS). Elles sont illisibles sans les clés de la session.",
        ],
    );
    expect(
        &tls(&tls_record(21, &[2, 40])),
        [
            "Reports an encryption problem (alert 40)",
            "Signale un problème de chiffrement (alerte 40)",
            "192.168.1.10 reports a problem in the encrypted session to 93.184.216.34 (TLS alert 40).",
            "192.168.1.10 signale à 93.184.216.34 un problème dans la session chiffrée (alerte TLS 40).",
        ],
    );
}
