//! A few words saying what a packet does, for one row of the packet list.
//!
//! Addresses and ports have their own columns: they only appear here when they are the
//! content of the message, as in ARP.

use crate::lookup::{
    TcpAction, address, cut, dns_addresses, dns_code, dns_message, dns_record_type, field,
    known_address, layers, may_hide_site, name, number, quote, tcp_action, text, udp_size,
    undelivered_reason,
};
use crate::{Lang, local, russian, say};
use octetry_core::{Address, DissectionView, FieldValue, LayerView};

/// Length aimed at, in characters. Only names taken from the packet are cut to reach it.
const MAX_HEADLINE: usize = 60;
/// A name is never cut below this.
const MIN_NAME: usize = 12;

/// Says what a packet does in about 60 characters, without final period. Never empty.
///
/// It needs a dissection at `Detail::Fields`; without fields it only names the protocol.
pub fn headline(view: DissectionView<'_>, lang: Lang) -> String {
    let layers = layers(view.layers());
    let innermost = layers.last().map(|layer| layer.protocol().spec().short_name);
    // The innermost layer that has something to say wins.
    layers.iter().rev().find_map(|layer| describe(view, &layers, *layer, lang)).unwrap_or_else(
        || match innermost {
            Some(protocol) => say!(
                lang,
                "{protocol} packet",
                "Paquet {protocol}",
                "Paquete {protocol}",
                "{protocol}-Paket",
                "Пакет {protocol}"
            ),
            None => say!(
                lang,
                "Not decoded",
                "Non décodé",
                "No decodificado",
                "Nicht dekodiert",
                "Не разобрано"
            ),
        },
    )
}

fn describe(
    view: DissectionView<'_>,
    layers: &[LayerView<'_>],
    layer: LayerView<'_>,
    lang: Lang,
) -> Option<String> {
    match name(layer) {
        "eth" => Some({
            let what = lang.pick([
                "Ethernet frame",
                "Trame Ethernet",
                "Trama Ethernet",
                "Ethernet-Frame",
                "Кадр Ethernet",
            ]);
            carried(layer, "eth.type", what)
        }),
        "arp" => arp(layer, lang),
        "ip" => fragment(number(layer, "ip.frag_offset"), lang)
            .or_else(|| Some(ip(layer, "IPv4", ("ip.src", "ip.proto"), lang))),
        "ipv6" => Some(ip(layer, "IPv6", ("ipv6.src", "ipv6.nxt"), lang)),
        "ipv6.fraghdr" => fragment(number(layer, "ipv6.fraghdr.offset"), lang),
        "icmp" => Some(icmp(layer, lang)),
        "icmpv6" => Some(icmpv6(layers, layer, lang)),
        "tcp" => Some(tcp(layer, lang)),
        "udp" => Some(match udp_size(layer, view) {
            Some(0) => say!(
                lang,
                "Empty UDP datagram",
                "Datagramme UDP vide",
                "Datagrama UDP vacío",
                "Leeres UDP-Datagramm",
                "Пустая датаграмма UDP"
            ),
            size => sends(size, lang),
        }),
        "dns" => dns(layer, lang),
        "dhcp" => dhcp(layer, lang),
        "http" => http(layer, lang),
        "tls" => tls(layer, lang),
        "quic" => Some(quic(layer, lang)),
        // The headline does not name the addresses, which have their own columns.
        other => local::describe(other, layer, ("", ""), lang).map(|(text, _)| text),
    }
}

/// Builds a text around a name taken from the packet, cut so that the whole fits.
fn fit(name: &str, build: impl Fn(&str) -> String) -> String {
    let full = build(name);
    let excess = full.chars().count().saturating_sub(MAX_HEADLINE);
    if excess == 0 {
        return full;
    }
    // One more, for the ellipsis.
    let keep = name.chars().count().saturating_sub(excess + 1).max(MIN_NAME);
    build(&cut(name, keep))
}

/// A name as it is if nobody can take it for the words around it, otherwise quoted.
fn shown(name: &str, lang: Lang) -> String {
    if name.chars().all(|c| c.is_ascii_graphic() || c == '…') {
        name.to_owned()
    } else {
        quote(name, lang)
    }
}

/// French `de`, elided before a vowel.
fn de(name: &str) -> String {
    if name.starts_with(|c: char| "aeiouAEIOU".contains(c)) {
        format!("d'{name}")
    } else {
        format!("de {name}")
    }
}

/// `1,460` in English, `1.460` in German, `1 460` elsewhere.
fn grouped(value: u64, lang: Lang) -> String {
    let digits = value.to_string();
    let mut text = String::with_capacity(digits.len() * 2);
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(lang.pick([',', '\u{a0}', '\u{a0}', '.', '\u{a0}']));
        }
        text.push(digit);
    }
    text
}

fn sends(size: Option<u64>, lang: Lang) -> String {
    match size {
        None => say!(
            lang,
            "Sends data",
            "Envoie des données",
            "Envía datos",
            "Sendet Daten",
            "Отправляет данные"
        ),
        Some(1) => say!(
            lang,
            "Sends 1 byte",
            "Envoie 1 octet",
            "Envía 1 byte",
            "Sendet 1 Byte",
            "Отправляет 1 байт"
        ),
        Some(size) => {
            let bytes = russian(size, "байт", "байта", "байт");
            let size = grouped(size, lang);
            say!(
                lang,
                "Sends {size} bytes",
                "Envoie {size} octets",
                "Envía {size} bytes",
                "Sendet {size} Byte",
                "Отправляет {size} {bytes}"
            )
        }
    }
}

/// A frame or packet whose content was not decoded: names the content it announces.
fn carried(layer: LayerView<'_>, field_name: &str, what: &str) -> String {
    let Some(content) = field(layer, field_name) else { return what.to_owned() };
    let FieldValue::Unsigned(value) = content.value() else { return what.to_owned() };
    match content.spec().value_name.and_then(|names| names(value)) {
        Some(protocol) => format!("{what} ({protocol})"),
        None => format!("{what} (0x{value:02x})"),
    }
}

fn ip(layer: LayerView<'_>, version: &str, (src, next): (&str, &str), lang: Lang) -> String {
    if layer.root().is_some() && address(layer, src).is_none() {
        return say!(
            lang,
            "Unreadable {version} packet",
            "Paquet {version} illisible",
            "Paquete {version} ilegible",
            "Unlesbares {version}-Paket",
            "Нечитаемый пакет {version}"
        );
    }
    let what = say!(
        lang,
        "{version} packet",
        "Paquet {version}",
        "Paquete {version}",
        "{version}-Paket",
        "Пакет {version}"
    );
    carried(layer, next, &what)
}

fn fragment(offset: Option<u64>, lang: Lang) -> Option<String> {
    offset.filter(|offset| *offset > 0).map(|_| {
        say!(
            lang,
            "Piece of a larger packet",
            "Morceau d'un paquet plus grand",
            "Fragmento de un paquete más grande",
            "Teil eines größeren Pakets",
            "Часть более крупного пакета"
        )
    })
}

fn who_has(address: Address, lang: Lang) -> String {
    say!(
        lang,
        "Who has {address}?",
        "Qui a {address}\u{a0}?",
        "¿Quién tiene {address}?",
        "Wer hat {address}?",
        "У кого адрес {address}?"
    )
}

fn checks_free(address: Address, lang: Lang) -> String {
    say!(
        lang,
        "Checks that {address} is free",
        "Vérifie que {address} est libre",
        "Comprueba que {address} esté libre",
        "Prüft, ob {address} frei ist",
        "Проверяет, свободен ли {address}"
    )
}

fn arp(layer: LayerView<'_>, lang: Lang) -> Option<String> {
    let src = address(layer, "arp.src.proto_ipv4")?;
    let dst = address(layer, "arp.dst.proto_ipv4")?;
    Some(match number(layer, "arp.opcode")? {
        1 | 2 if src == dst => {
            say!(
                lang,
                "Announces its address {src}",
                "Annonce son adresse {src}",
                "Anuncia su dirección {src}",
                "Gibt seine Adresse {src} bekannt",
                "Объявляет свой адрес {src}"
            )
        }
        1 if known_address(layer, "arp.src.proto_ipv4").is_none() => checks_free(dst, lang),
        1 => who_has(dst, lang),
        2 => {
            let mac = address(layer, "arp.src.hw_mac")?;
            say!(
                lang,
                "{src} is at {mac}",
                "{src} est à l'adresse {mac}",
                "{src} está en {mac}",
                "{src} hat die Adresse {mac}",
                "{src} имеет адрес {mac}"
            )
        }
        _ => return None,
    })
}

fn ping(lang: Lang) -> String {
    say!(lang, "Ping", "Ping", "Ping", "Ping", "Пинг")
}

fn pong(lang: Lang) -> String {
    say!(
        lang,
        "Ping reply",
        "Réponse au ping",
        "Respuesta al ping",
        "Antwort auf den Ping",
        "Ответ на пинг"
    )
}

fn redirect(lang: Lang) -> String {
    say!(
        lang,
        "Advises another router",
        "Conseille un autre routeur",
        "Aconseja otro router",
        "Empfiehlt einen anderen Router",
        "Советует другой маршрутизатор"
    )
}

fn expired(code: Option<u64>, lang: Lang) -> String {
    match code {
        Some(1) => say!(
            lang,
            "Some fragments never arrived",
            "Des fragments ne sont pas arrivés",
            "Algunos fragmentos no llegaron",
            "Einige Fragmente kamen nie an",
            "Часть фрагментов не дошла"
        ),
        _ => {
            say!(
                lang,
                "A packet crossed too many routers",
                "Un paquet a traversé trop de routeurs",
                "Un paquete cruzó demasiados routers",
                "Ein Paket lief über zu viele Router",
                "Пакет прошёл слишком много маршрутизаторов"
            )
        }
    }
}

fn control(lang: Lang) -> String {
    say!(
        lang,
        "Network control message",
        "Message de contrôle du réseau",
        "Mensaje de control de la red",
        "Steuernachricht des Netzwerks",
        "Служебное сообщение сети"
    )
}

fn undelivered(reason: &str, lang: Lang) -> String {
    say!(
        lang,
        "Not delivered: {reason}",
        "Non remis\u{a0}: {reason}",
        "No entregado: {reason}",
        "Nicht zugestellt: {reason}",
        "Не доставлено: {reason}"
    )
}

fn icmp(layer: LayerView<'_>, lang: Lang) -> String {
    if let Some(reason) = undelivered_reason(layer, lang) {
        return undelivered(reason, lang);
    }
    match number(layer, "icmp.type") {
        Some(0) => pong(lang),
        Some(5) => redirect(lang),
        Some(8) => ping(lang),
        Some(11) => expired(number(layer, "icmp.code"), lang),
        _ => control(lang),
    }
}

fn icmpv6(layers: &[LayerView<'_>], layer: LayerView<'_>, lang: Lang) -> String {
    if let Some(reason) = undelivered_reason(layer, lang) {
        return undelivered(reason, lang);
    }
    // The unspecified address means that the sender has none yet.
    let has_no_address = || {
        let source = layers.iter().rev().find_map(|layer| address(*layer, "ipv6.src"));
        source == Some(Address::Ipv6([0; 16].into()))
    };
    let target = |name| address(layer, name);
    match number(layer, "icmpv6.type") {
        Some(3) => expired(number(layer, "icmpv6.code"), lang),
        Some(128) => ping(lang),
        Some(129) => pong(lang),
        Some(133) => say!(
            lang,
            "Looks for routers",
            "Cherche les routeurs",
            "Busca routers",
            "Sucht nach Routern",
            "Ищет маршрутизаторы"
        ),
        Some(134) => {
            say!(
                lang,
                "Announces the network settings",
                "Annonce les réglages du réseau",
                "Anuncia los ajustes de la red",
                "Gibt die Netzwerkeinstellungen bekannt",
                "Объявляет настройки сети"
            )
        }
        Some(135) => match target("icmpv6.nd.ns.target_address") {
            Some(target) if has_no_address() => checks_free(target, lang),
            Some(target) => who_has(target, lang),
            None => control(lang),
        },
        Some(136) => match target("icmpv6.nd.na.target_address") {
            Some(target) => say!(
                lang,
                "Holds {target}",
                "Possède {target}",
                "Tiene {target}",
                "Besitzt {target}",
                "Владеет адресом {target}"
            ),
            None => control(lang),
        },
        Some(137) => redirect(lang),
        _ => control(lang),
    }
}

fn tcp(layer: LayerView<'_>, lang: Lang) -> String {
    let Some(flags) = number(layer, "tcp.flags") else {
        return say!(
            lang,
            "Incomplete TCP segment",
            "Segment TCP incomplet",
            "Segmento TCP incompleto",
            "Unvollständiges TCP-Segment",
            "Неполный сегмент TCP"
        );
    };
    match tcp_action(flags) {
        TcpAction::Open => say!(
            lang,
            "Opens a connection",
            "Ouvre une connexion",
            "Abre una conexión",
            "Öffnet eine Verbindung",
            "Открывает соединение"
        ),
        TcpAction::Accept => say!(
            lang,
            "Accepts the connection",
            "Accepte la connexion",
            "Acepta la conexión",
            "Nimmt die Verbindung an",
            "Принимает соединение"
        ),
        TcpAction::Reset => {
            say!(
                lang,
                "Refuses or cuts the connection",
                "Refuse ou coupe la connexion",
                "Rechaza o corta la conexión",
                "Verweigert oder trennt die Verbindung",
                "Отклоняет или обрывает соединение"
            )
        }
        TcpAction::Finish => {
            say!(
                lang,
                "Ends its side of the connection",
                "Termine son côté de la connexion",
                "Cierra su lado de la conexión",
                "Beendet seine Seite der Verbindung",
                "Закрывает соединение со своей стороны"
            )
        }
        TcpAction::Unusual => {
            say!(
                lang,
                "Unusual combination of flags",
                "Combinaison de drapeaux inhabituelle",
                "Combinación de flags poco habitual",
                "Ungewöhnliche Kombination von Flags",
                "Необычное сочетание флагов"
            )
        }
        TcpAction::Transfer => match number(layer, "tcp.len") {
            Some(0) => say!(
                lang,
                "Confirms receipt",
                "Confirme la réception",
                "Confirma la recepción",
                "Bestätigt den Empfang",
                "Подтверждает получение"
            ),
            size => sends(size, lang),
        },
    }
}

fn dns(layer: LayerView<'_>, lang: Lang) -> Option<String> {
    let message = dns_message(layer)?;
    let is_response = number(message, "dns.flags.response")? != 0;
    if number(message, "dns.flags.opcode").is_some_and(|opcode| opcode != 0) {
        return Some(say!(
            lang,
            "DNS management message",
            "Message de gestion DNS",
            "Mensaje de gestión DNS",
            "DNS-Verwaltungsnachricht",
            "Служебное сообщение DNS"
        ));
    }
    let asked = text(message, "dns.qry.name");
    if is_response {
        return Some(dns_response(message, asked, lang));
    }
    let Some(asked) = asked else {
        return Some(say!(
            lang,
            "DNS question",
            "Question DNS",
            "Pregunta DNS",
            "DNS-Anfrage",
            "Запрос DNS"
        ));
    };
    let kind = number(message, "dns.qry.type");
    Some(fit(&asked, |name| {
        let name = shown(name, lang);
        let of_name = de(&name);
        match (kind, kind.and_then(dns_record_type)) {
            (Some(1 | 28), _) => {
                say!(
                    lang,
                    "Asks for the address of {name}",
                    "Demande l'adresse {of_name}",
                    "Pide la dirección de {name}",
                    "Fragt nach der Adresse von {name}",
                    "Запрашивает адрес {name}"
                )
            }
            (_, Some(kind)) => say!(
                lang,
                "Asks for the {kind} records of {name}",
                "Demande les enregistrements {kind} {of_name}",
                "Pide los registros {kind} de {name}",
                "Fragt nach den {kind}-Einträgen von {name}",
                "Запрашивает записи {kind} для {name}"
            ),
            _ => say!(
                lang,
                "Asks about {name}",
                "Se renseigne sur {name}",
                "Pregunta por {name}",
                "Fragt nach {name}",
                "Спрашивает про {name}"
            ),
        }
    }))
}

fn dns_response(message: octetry_core::FieldRef<'_>, asked: Option<String>, lang: Lang) -> String {
    let code = dns_code(message);
    match code {
        Some(16) => {
            return say!(
                lang,
                "DNS version not supported",
                "Version de DNS non prise en charge",
                "Versión de DNS no admitida",
                "DNS-Version nicht unterstützt",
                "Версия DNS не поддерживается"
            );
        }
        Some(23) => {
            return say!(
                lang,
                "Asks to retry with a new DNS cookie",
                "Demande un nouvel essai avec un autre cookie DNS",
                "Pide reintentar con una nueva cookie DNS",
                "Bittet um neuen Versuch mit neuem DNS-Cookie",
                "Просит повторить с новым cookie DNS"
            );
        }
        Some(0) | None if number(message, "dns.flags.truncated") == Some(1) => {
            return say!(
                lang,
                "Answer too long, to ask again over TCP",
                "Réponse trop longue, à redemander en TCP",
                "Respuesta demasiado larga, hay que repetir por TCP",
                "Antwort zu lang, erneut über TCP fragen",
                "Ответ слишком длинный, нужен повтор по TCP"
            );
        }
        _ => {}
    }
    let found = dns_addresses(message).next();
    // Multicast answers carry no question.
    let subject = asked.or_else(|| {
        let answers = field(message, "dns.answers")?;
        text(answers, "dns.resp.name")
    });
    let Some(subject) = subject else {
        return say!(
            lang,
            "DNS answer",
            "Réponse DNS",
            "Respuesta DNS",
            "DNS-Antwort",
            "Ответ DNS"
        );
    };
    let is_empty = number(message, "dns.count.answers") == Some(0);
    fit(&subject, |name| {
        let name = shown(name, lang);
        match (code, found) {
            (Some(0), Some(ip)) => say!(
                lang,
                "{name} is at {ip}",
                "{name} est à l'adresse {ip}",
                "{name} está en {ip}",
                "{name} hat die Adresse {ip}",
                "{name} имеет адрес {ip}"
            ),
            (Some(0), None) if is_empty => {
                say!(
                    lang,
                    "No such record for {name}",
                    "Rien de ce type pour {name}",
                    "No hay registros de ese tipo para {name}",
                    "Kein solcher Eintrag für {name}",
                    "Нет такой записи для {name}"
                )
            }
            (Some(0) | None, _) => {
                let of_name = de(&name);
                say!(
                    lang,
                    "Answers about {name}",
                    "Répond au sujet {of_name}",
                    "Responde sobre {name}",
                    "Antwortet zu {name}",
                    "Отвечает про {name}"
                )
            }
            (Some(2), _) => {
                say!(
                    lang,
                    "Server failed to find {name}",
                    "Le serveur n'a pas pu trouver {name}",
                    "El servidor no pudo encontrar {name}",
                    "Der Server konnte {name} nicht finden",
                    "Сервер не смог найти {name}"
                )
            }
            (Some(3), _) => say!(
                lang,
                "{name} does not exist",
                "{name} n'existe pas",
                "{name} no existe",
                "{name} existiert nicht",
                "{name} не существует"
            ),
            (Some(5), _) => {
                say!(
                    lang,
                    "Refuses to answer about {name}",
                    "Refuse de répondre pour {name}",
                    "Se niega a responder sobre {name}",
                    "Verweigert die Antwort zu {name}",
                    "Отказывается отвечать про {name}"
                )
            }
            (Some(code), _) => {
                say!(
                    lang,
                    "DNS error {code} about {name}",
                    "Erreur DNS {code} pour {name}",
                    "Error DNS {code} sobre {name}",
                    "DNS-Fehler {code} zu {name}",
                    "Ошибка DNS {code} для {name}"
                )
            }
        }
    })
}

fn dhcp(layer: LayerView<'_>, lang: Lang) -> Option<String> {
    let your = known_address(layer, "dhcp.ip.your");
    Some(match (number(layer, "dhcp.option.dhcp")?, your) {
        (1, _) => say!(
            lang,
            "Looks for a DHCP server",
            "Cherche un serveur DHCP",
            "Busca un servidor DHCP",
            "Sucht einen DHCP-Server",
            "Ищет сервер DHCP"
        ),
        (2, Some(ip)) => say!(
            lang,
            "Offers the address {ip}",
            "Propose l'adresse {ip}",
            "Ofrece la dirección {ip}",
            "Bietet die Adresse {ip} an",
            "Предлагает адрес {ip}"
        ),
        (2, None) => say!(
            lang,
            "Offers an address",
            "Propose une adresse",
            "Ofrece una dirección",
            "Bietet eine Adresse an",
            "Предлагает адрес"
        ),
        (3, _) => match known_address(layer, "dhcp.option.requested_ip_address") {
            Some(ip) => say!(
                lang,
                "Asks to use the address {ip}",
                "Demande l'adresse {ip}",
                "Pide usar la dirección {ip}",
                "Möchte die Adresse {ip} nutzen",
                "Просит адрес {ip}"
            ),
            None => {
                say!(
                    lang,
                    "Asks to use or keep an address",
                    "Demande ou renouvelle une adresse",
                    "Pide usar o conservar una dirección",
                    "Möchte eine Adresse nutzen oder behalten",
                    "Просит выдать или продлить адрес"
                )
            }
        },
        (4, _) => {
            say!(
                lang,
                "Declines an address already in use",
                "Refuse une adresse déjà utilisée",
                "Rechaza una dirección ya en uso",
                "Lehnt eine bereits benutzte Adresse ab",
                "Отказывается от уже занятого адреса"
            )
        }
        (5, Some(ip)) => say!(
            lang,
            "Confirms the address {ip}",
            "Confirme l'adresse {ip}",
            "Confirma la dirección {ip}",
            "Bestätigt die Adresse {ip}",
            "Подтверждает адрес {ip}"
        ),
        (5, None) => say!(
            lang,
            "Sends network settings",
            "Envoie les réglages du réseau",
            "Envía los ajustes de la red",
            "Sendet Netzwerkeinstellungen",
            "Отправляет настройки сети"
        ),
        (6, _) => say!(
            lang,
            "Refuses the requested address",
            "Refuse l'adresse demandée",
            "Rechaza la dirección pedida",
            "Lehnt die gewünschte Adresse ab",
            "Отказывает в запрошенном адресе"
        ),
        (7, _) => say!(
            lang,
            "Gives its address back",
            "Rend son adresse",
            "Devuelve su dirección",
            "Gibt seine Adresse zurück",
            "Возвращает свой адрес"
        ),
        (8, _) => say!(
            lang,
            "Asks for network settings",
            "Demande les réglages du réseau",
            "Pide los ajustes de la red",
            "Fragt nach Netzwerkeinstellungen",
            "Запрашивает настройки сети"
        ),
        _ => return None,
    })
}

fn http(layer: LayerView<'_>, lang: Lang) -> Option<String> {
    match number(layer, "http.response.code") {
        Some(101) => {
            return Some(say!(
                lang,
                "Switches to another protocol (101)",
                "Passe à un autre protocole (101)",
                "Cambia a otro protocolo (101)",
                "Wechselt zu einem anderen Protokoll (101)",
                "Переходит на другой протокол (101)"
            ));
        }
        Some(code) => {
            // The words of the server itself, usual in every language.
            let phrase = text(layer, "http.response.phrase").unwrap_or_default();
            return Some(fit(&phrase, |phrase| {
                // Several words are expected here: only unusual characters call for quotes.
                let is_plain = phrase.chars().all(|c| c.is_ascii_graphic() || " …".contains(c));
                let phrase = if is_plain { phrase.to_owned() } else { quote(phrase, lang) };
                let text = say!(
                    lang,
                    "Answers {code} {phrase}",
                    "Répond {code} {phrase}",
                    "Responde {code} {phrase}",
                    "Antwortet {code} {phrase}",
                    "Отвечает {code} {phrase}"
                );
                text.trim_end().to_owned()
            }));
        }
        None => {}
    }
    let method = shown(&cut(&text(layer, "http.request.method")?, MIN_NAME), lang);
    let Some(uri) = text(layer, "http.request.uri") else {
        return Some(say!(
            lang,
            "Web request {method}",
            "Requête web {method}",
            "Petición web {method}",
            "Web-Anfrage {method}",
            "Веб-запрос {method}"
        ));
    };
    Some(fit(&uri, |uri| {
        let uri = shown(uri, lang);
        say!(
            lang,
            "Requests {uri} with {method}",
            "Demande {uri} avec {method}",
            "Pide {uri} con {method}",
            "Fordert {uri} mit {method} an",
            "Запрашивает {uri} методом {method}"
        )
    }))
}

fn tls(layer: LayerView<'_>, lang: Lang) -> Option<String> {
    let setup = || {
        say!(
            lang,
            "Continues setting up encryption",
            "Poursuit la mise en place du chiffrement",
            "Sigue preparando el cifrado",
            "Richtet die Verschlüsselung weiter ein",
            "Продолжает настройку шифрования"
        )
    };
    Some(match number(layer, "tls.handshake.type") {
        Some(1) => client_hello(layer, lang),
        Some(2) => {
            say!(
                lang,
                "Chooses the encryption settings",
                "Choisit les réglages de chiffrement",
                "Elige los ajustes de cifrado",
                "Wählt die Verschlüsselungseinstellungen",
                "Выбирает параметры шифрования"
            )
        }
        Some(_) => setup(),
        None => match number(layer, "tls.record.content_type")? {
            20 | 22 => setup(),
            21 => match number(layer, "tls.alert_message.desc") {
                Some(0) => say!(
                    lang,
                    "Ends the encrypted session",
                    "Termine la session chiffrée",
                    "Termina la sesión cifrada",
                    "Beendet die verschlüsselte Sitzung",
                    "Завершает зашифрованный сеанс"
                ),
                Some(reason) => say!(
                    lang,
                    "Reports an encryption problem (alert {reason})",
                    "Signale un problème de chiffrement (alerte {reason})",
                    "Avisa de un problema de cifrado (alerta {reason})",
                    "Meldet ein Verschlüsselungsproblem (Alert {reason})",
                    "Сообщает о проблеме шифрования (предупреждение {reason})"
                ),
                None => say!(
                    lang,
                    "Unreadable TLS alert",
                    "Alerte TLS illisible",
                    "Alerta TLS ilegible",
                    "Unlesbarer TLS-Alert",
                    "Нечитаемое предупреждение TLS"
                ),
            },
            23 => say!(
                lang,
                "Sends encrypted data",
                "Envoie des données chiffrées",
                "Envía datos cifrados",
                "Sendet verschlüsselte Daten",
                "Отправляет зашифрованные данные"
            ),
            _ => say!(
                lang,
                "TLS message",
                "Message TLS",
                "Mensaje TLS",
                "TLS-Nachricht",
                "Сообщение TLS"
            ),
        },
    })
}

fn client_hello(layer: LayerView<'_>, lang: Lang) -> String {
    let Some(site) = text(layer, "tls.handshake.extensions_server_name") else {
        return say!(
            lang,
            "Starts an encrypted session",
            "Ouvre une session chiffrée",
            "Inicia una sesión cifrada",
            "Beginnt eine verschlüsselte Sitzung",
            "Начинает зашифрованный сеанс"
        );
    };
    let is_doubtful = may_hide_site(layer);
    fit(&site, |site| {
        let site = shown(site, lang);
        if is_doubtful {
            say!(
                lang,
                "Starts an encrypted session, announces {site}",
                "Ouvre une session chiffrée, annonce {site}",
                "Inicia una sesión cifrada, anuncia {site}",
                "Beginnt eine verschlüsselte Sitzung, nennt {site}",
                "Начинает зашифрованный сеанс, называет {site}"
            )
        } else {
            say!(
                lang,
                "Starts an encrypted session with {site}",
                "Ouvre une session chiffrée avec {site}",
                "Inicia una sesión cifrada con {site}",
                "Beginnt eine verschlüsselte Sitzung mit {site}",
                "Начинает зашифрованный сеанс с {site}"
            )
        }
    })
}

fn quic(layer: LayerView<'_>, lang: Lang) -> String {
    // The numbers of the packet types depend on the version.
    match (number(layer, "quic.version"), number(layer, "quic.long.packet_type")) {
        (Some(0), _) => {
            say!(
                lang,
                "Lists the QUIC versions it accepts",
                "Indique les versions de QUIC acceptées",
                "Indica las versiones de QUIC que acepta",
                "Nennt die akzeptierten QUIC-Versionen",
                "Перечисляет принимаемые версии QUIC"
            )
        }
        (Some(1), Some(1)) => {
            say!(
                lang,
                "Sends early encrypted data",
                "Envoie déjà des données chiffrées",
                "Envía ya datos cifrados",
                "Sendet vorab verschlüsselte Daten",
                "Отправляет ранние зашифрованные данные"
            )
        }
        (Some(1), Some(3)) => {
            say!(
                lang,
                "Asks to retry and prove the address",
                "Demande de prouver l'adresse",
                "Pide reintentar y demostrar la dirección",
                "Verlangt neuen Versuch mit Adressnachweis",
                "Просит повторить и подтвердить адрес"
            )
        }
        (Some(_), _) => {
            say!(
                lang,
                "Sets up an encrypted connection",
                "Établit une connexion chiffrée",
                "Establece una conexión cifrada",
                "Baut eine verschlüsselte Verbindung auf",
                "Устанавливает зашифрованное соединение"
            )
        }
        (None, _) => say!(
            lang,
            "Sends encrypted data",
            "Envoie des données chiffrées",
            "Envía datos cifrados",
            "Sendet verschlüsselte Daten",
            "Отправляет зашифрованные данные"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thousands_are_grouped() {
        for (value, en, fr) in [
            (0, "0", "0"),
            (999, "999", "999"),
            (1460, "1,460", "1\u{a0}460"),
            (1_234_567, "1,234,567", "1\u{a0}234\u{a0}567"),
        ] {
            assert_eq!(grouped(value, Lang::En), en);
            for lang in [Lang::Fr, Lang::Es, Lang::Ru] {
                assert_eq!(grouped(value, lang), fr);
            }
            assert_eq!(grouped(value, Lang::De), en.replace(',', "."));
        }
    }

    #[test]
    fn only_the_name_is_cut() {
        let long = "a".repeat(80);
        let text = fit(&long, |name| format!("Asks for {name} now"));
        assert_eq!(text.chars().count(), MAX_HEADLINE);
        assert!(text.starts_with("Asks for aaa") && text.ends_with("a… now"), "{text}");
        assert_eq!(fit("short", |name| format!("Asks for {name}")), "Asks for short");
    }

    #[test]
    fn names_that_could_mislead_are_quoted() {
        assert_eq!(shown("www.example.com", Lang::En), "www.example.com");
        assert_eq!(shown("a does not exist", Lang::En), "\"a does not exist\"");
        assert_eq!(shown("été", Lang::Fr), "«\u{a0}été\u{a0}»");
        assert_eq!(shown("été", Lang::Es), "«été»");
        assert_eq!(shown("été", Lang::De), "„été“");
        assert_eq!(shown("été", Lang::Ru), "«été»");
    }

    #[test]
    fn russian_sizes_agree() {
        for (size, text) in [
            (1, "Отправляет 1 байт"),
            (11, "Отправляет 11 байт"),
            (21, "Отправляет 21 байт"),
            (22, "Отправляет 22 байта"),
            (1460, "Отправляет 1\u{a0}460 байт"),
        ] {
            assert_eq!(sends(Some(size), Lang::Ru), text);
        }
    }
}
