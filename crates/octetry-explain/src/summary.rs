//! One or two sentences saying what a packet does.
//!
//! Fields are looked up by name, so that this crate depends on no dissector. A field
//! that is missing makes the sentence less precise, never wrong.

use crate::lookup::{
    TcpAction, address, dns_addresses, dns_code, dns_message, dns_record_type, field,
    known_address, layers, may_hide_site, name, number, quote, tcp_action, text, udp_size,
    undelivered_reason,
};
use crate::{Lang, Transport, local, port_name, russian, say};
use octetry_core::{Address, DissectionView, FieldRef, FieldValue, LayerView};

/// Addresses of a DNS response listed in a sentence.
const MAX_ADDRESSES: usize = 3;

/// Says what a packet does. Never empty.
///
/// In `Detail::Layers` mode there are no fields, and the text stays general.
pub fn summary(view: DissectionView<'_>, lang: Lang) -> String {
    let mut layers = layers(view.layers());
    let innermost = layers.last().map(|layer| layer.protocol().spec().short_name);
    // The innermost layer that has something to say wins.
    while let Some(layer) = layers.last().copied() {
        let packet = Packet { view, layers: &layers, lang };
        if let Some(text) = packet.describe(layer) {
            return text;
        }
        layers.pop();
    }
    match innermost {
        Some(protocol) => say!(
            lang,
            "octetry recognized {protocol} in this packet, but not enough to say what it does.",
            "octetry a reconnu {protocol} dans ce paquet, mais pas assez pour dire à quoi il sert.",
            "octetry reconoció {protocol} en este paquete, pero no lo suficiente para decir qué hace.",
            "octetry hat {protocol} in diesem Paket erkannt, aber nicht genug, um zu sagen, was es bewirkt.",
            "octetry распознал {protocol} в этом пакете, но этого недостаточно, чтобы сказать, что он делает."
        ),
        None => say!(
            lang,
            "octetry could not decode the start of this packet, so it cannot say what it does.",
            "octetry n'a pas pu décoder le début de ce paquet et ne peut donc pas dire à quoi il sert.",
            "octetry no pudo decodificar el principio de este paquete, así que no puede decir qué hace.",
            "octetry konnte den Anfang dieses Pakets nicht dekodieren und kann daher nicht sagen, was es bewirkt.",
            "octetry не смог декодировать начало этого пакета и поэтому не может сказать, что он делает."
        ),
    }
}

/// Text of a field between quotation marks.
fn quoted(layer: LayerView<'_>, name: &str, lang: Lang) -> Option<String> {
    text(layer, name).map(|text| quote(&text, lang))
}

/// `7 bytes of data`; the amount is left out when unknown.
fn data(size: Option<u64>, lang: Lang) -> String {
    match size {
        None => say!(lang, "data", "des données", "datos", "Daten", "данные"),
        Some(1) => say!(
            lang,
            "1 byte of data",
            "1 octet de données",
            "1 byte de datos",
            "1 Byte Daten",
            "1 байт данных"
        ),
        Some(n) => {
            let bytes = russian(n, "байт", "байта", "байт");
            say!(
                lang,
                "{n} bytes of data",
                "{n} octets de données",
                "{n} bytes de datos",
                "{n} Byte Daten",
                "{n} {bytes} данных"
            )
        }
    }
}

/// Layers up to the one being described.
struct Packet<'a, 'l> {
    view: DissectionView<'a>,
    layers: &'l [LayerView<'a>],
    lang: Lang,
}

impl<'a> Packet<'a, '_> {
    fn describe(&self, layer: LayerView<'a>) -> Option<String> {
        match name(layer) {
            "eth" => Some(self.ethernet(layer)),
            "arp" => self.arp(layer),
            "ip" => Some(self.ip(layer, "IPv4", "ip.proto")),
            "ipv6" => Some(self.ip(layer, "IPv6", "ipv6.nxt")),
            "ipv6.fraghdr" => self.fragment(number(layer, "ipv6.fraghdr.offset")),
            "icmp" => Some(self.icmp(layer)),
            "icmpv6" => Some(self.icmpv6(layer)),
            "tcp" => Some(self.tcp(layer)),
            "udp" => Some(self.udp(layer)),
            "dns" => self.dns(layer),
            "dhcp" => self.dhcp(layer),
            "http" => self.http(layer),
            "tls" => self.tls(layer),
            "quic" => Some(self.quic(layer)),
            other => {
                let (src, dst) = self.ends();
                local::describe(other, layer, (&src, &dst), self.lang).map(|(_, text)| text)
            }
        }
    }

    /// Source and destination declared by the closest layer that has addresses.
    fn addresses(&self) -> Option<(Address, Address)> {
        for layer in self.layers.iter().rev() {
            let (src, dst) = match name(*layer) {
                "ip" => ("ip.src", "ip.dst"),
                "ipv6" => ("ipv6.src", "ipv6.dst"),
                "eth" => ("eth.src", "eth.dst"),
                _ => continue,
            };
            if layer.root().is_none() {
                break;
            }
            return address(*layer, src).zip(address(*layer, dst));
        }
        // No fields were kept: the endpoints are all there is.
        self.view.dissection().endpoints().addresses
    }

    /// Source, capitalized to start a sentence, and destination.
    fn ends(&self) -> (String, String) {
        match self.addresses() {
            Some((src, dst)) => (src.to_string(), dst.to_string()),
            None => (
                self.lang
                    .pick([
                        "An unknown address",
                        "Une adresse inconnue",
                        "Una dirección desconocida",
                        "Eine unbekannte Adresse",
                        "Неизвестный адрес",
                    ])
                    .to_owned(),
                self.lang
                    .pick([
                        "an unknown address",
                        "une adresse inconnue",
                        "una dirección desconocida",
                        "eine unbekannte Adresse",
                        "неизвестный адрес",
                    ])
                    .to_owned(),
            ),
        }
    }

    fn ethernet(&self, layer: LayerView<'a>) -> String {
        let lang = self.lang;
        let Some((src, dst)) = self.addresses() else {
            return say!(
                lang,
                "The addresses of this Ethernet frame could not be read.",
                "Les adresses de cette trame Ethernet n'ont pas pu être lues.",
                "No se pudieron leer las direcciones de esta trama Ethernet.",
                "Die Adressen dieses Ethernet-Frames konnten nicht gelesen werden.",
                "Не удалось прочитать адреса этого кадра Ethernet."
            );
        };
        let to = if dst == Address::Mac([0xFF; 6]) {
            say!(
                lang,
                "every device on the local network",
                "toutes les machines du réseau local",
                "todos los dispositivos de la red local",
                "alle Geräte im lokalen Netzwerk",
                "все устройства локальной сети"
            )
        } else {
            dst.to_string()
        };
        let content = match field(layer, "eth.type").map(|f| (f.spec().value_name, f.value())) {
            Some((names, FieldValue::Unsigned(value))) => {
                match names.and_then(|names| names(value)) {
                    Some(protocol) => {
                        say!(
                            lang,
                            " Announced content: {protocol}.",
                            " Contenu annoncé\u{a0}: {protocol}.",
                            " Contenido anunciado: {protocol}.",
                            " Angekündigter Inhalt: {protocol}.",
                            " Заявленное содержимое: {protocol}."
                        )
                    }
                    None => say!(
                        lang,
                        " Announced content: protocol 0x{value:04x}.",
                        " Contenu annoncé\u{a0}: protocole 0x{value:04x}.",
                        " Contenido anunciado: protocolo 0x{value:04x}.",
                        " Angekündigter Inhalt: Protokoll 0x{value:04x}.",
                        " Заявленное содержимое: протокол 0x{value:04x}."
                    ),
                }
            }
            _ => String::new(),
        };
        say!(
            lang,
            "{src} sends an Ethernet frame to {to}.{content}",
            "{src} envoie une trame Ethernet à {to}.{content}",
            "{src} envía una trama Ethernet a {to}.{content}",
            "{src} sendet einen Ethernet-Frame an {to}.{content}",
            "{src} отправляет кадр Ethernet на {to}.{content}"
        )
    }

    fn arp(&self, layer: LayerView<'a>) -> Option<String> {
        let lang = self.lang;
        let src = address(layer, "arp.src.proto_ipv4")?;
        let dst = address(layer, "arp.dst.proto_ipv4")?;
        let mac = address(layer, "arp.src.hw_mac");
        Some(match (number(layer, "arp.opcode")?, mac) {
            (1 | 2, Some(mac)) if src == dst => say!(
                lang,
                "The device {mac} announces to the local network that it uses the address {src} (ARP).",
                "La machine {mac} annonce au réseau local qu'elle utilise l'adresse {src} (ARP).",
                "El dispositivo {mac} anuncia a la red local que usa la dirección {src} (ARP).",
                "Das Gerät {mac} teilt dem lokalen Netzwerk mit, dass es die Adresse {src} verwendet (ARP).",
                "Устройство {mac} сообщает локальной сети, что использует адрес {src} (ARP)."
            ),
            (1, Some(mac)) if src == Address::Ipv4([0; 4].into()) => say!(
                lang,
                "The device {mac} checks whether the address {dst} is already in use on the local network (ARP).",
                "La machine {mac} vérifie si l'adresse {dst} est déjà utilisée sur le réseau local (ARP).",
                "El dispositivo {mac} comprueba si la dirección {dst} ya se usa en la red local (ARP).",
                "Das Gerät {mac} prüft, ob die Adresse {dst} im lokalen Netzwerk schon verwendet wird (ARP).",
                "Устройство {mac} проверяет, не занят ли уже адрес {dst} в локальной сети (ARP)."
            ),
            (1, _) => say!(
                lang,
                "{src} asks which device on the local network has the address {dst} (ARP).",
                "{src} demande quelle machine du réseau local possède l'adresse {dst} (ARP).",
                "{src} pregunta qué dispositivo de la red local tiene la dirección {dst} (ARP).",
                "{src} fragt, welches Gerät im lokalen Netzwerk die Adresse {dst} hat (ARP).",
                "{src} спрашивает, у какого устройства в локальной сети адрес {dst} (ARP)."
            ),
            (2, Some(mac)) => say!(
                lang,
                "{src} answers {dst} that its MAC address is {mac} (ARP).",
                "{src} répond à {dst} que son adresse MAC est {mac} (ARP).",
                "{src} responde a {dst} que su dirección MAC es {mac} (ARP).",
                "{src} antwortet {dst}, dass die eigene MAC-Adresse {mac} lautet (ARP).",
                "{src} в ответ сообщает {dst} свой MAC-адрес: {mac} (ARP)."
            ),
            _ => return None,
        })
    }

    fn ip(&self, layer: LayerView<'a>, version: &str, protocol: &str) -> String {
        let lang = self.lang;
        if self.addresses().is_none() {
            return say!(
                lang,
                "The addresses of this {version} packet could not be read, so octetry cannot say who sends it to whom.",
                "Les adresses de ce paquet {version} n'ont pas pu être lues, donc octetry ne peut pas dire qui l'envoie à qui.",
                "No se pudieron leer las direcciones de este paquete {version}, así que octetry no puede decir quién lo envía a quién.",
                "Die Adressen dieses {version}-Pakets konnten nicht gelesen werden, daher kann octetry nicht sagen, wer es an wen sendet.",
                "Не удалось прочитать адреса этого пакета {version}, поэтому octetry не может сказать, кто и кому его отправляет."
            );
        }
        let (src, dst) = self.ends();
        if let Some(text) = self.fragment(number(layer, "ip.frag_offset")) {
            return text;
        }
        let content = field(layer, protocol).and_then(|f| match f.value() {
            FieldValue::Unsigned(value) => f.spec().value_name?(value),
            _ => None,
        });
        let content = content
            .map(|p| {
                say!(
                    lang,
                    " Announced content: {p}.",
                    " Contenu annoncé\u{a0}: {p}.",
                    " Contenido anunciado: {p}.",
                    " Angekündigter Inhalt: {p}.",
                    " Заявленное содержимое: {p}."
                )
            })
            .unwrap_or_default();
        say!(
            lang,
            "{src} sends an {version} packet to {dst}.{content}",
            "{src} envoie un paquet {version} à {dst}.{content}",
            "{src} envía un paquete {version} a {dst}.{content}",
            "{src} sendet ein {version}-Paket an {dst}.{content}",
            "{src} отправляет пакет {version} на {dst}.{content}"
        )
    }

    /// Fragment other than the first; `None` otherwise.
    fn fragment(&self, offset: Option<u64>) -> Option<String> {
        let (lang, (src, dst)) = (self.lang, self.ends());
        let offset = offset.filter(|offset| *offset > 0)?;
        Some(say!(
            lang,
            "{src} sends {dst} a piece of a larger packet that was split into fragments (offset {offset}). Its content can only be understood with the first fragment.",
            "{src} envoie à {dst} un morceau d'un paquet plus grand, découpé en fragments (position {offset}). Son contenu ne se comprend qu'avec le premier fragment.",
            "{src} envía a {dst} un trozo de un paquete más grande, dividido en fragmentos (posición {offset}). Su contenido solo se entiende con el primer fragmento.",
            "{src} sendet an {dst} ein Stück eines größeren Pakets, das in Fragmente aufgeteilt wurde (Offset {offset}). Der Inhalt ist nur mit dem ersten Fragment verständlich.",
            "{src} отправляет на {dst} часть большего пакета, разделённого на фрагменты (смещение {offset}). Её содержимое можно понять только вместе с первым фрагментом."
        ))
    }

    fn icmp(&self, layer: LayerView<'a>) -> String {
        if let Some(reason) = undelivered_reason(layer, self.lang) {
            return self.undelivered(reason);
        }
        match number(layer, "icmp.type") {
            Some(0) => self.pong(),
            Some(5) => self.redirect(),
            Some(8) => self.ping(),
            Some(11) => self.expired(number(layer, "icmp.code")),
            Some(value) => self.control("ICMP", value),
            None => self.unread_control("ICMP"),
        }
    }

    fn icmpv6(&self, layer: LayerView<'a>) -> String {
        if let Some(reason) = undelivered_reason(layer, self.lang) {
            return self.undelivered(reason);
        }
        let (lang, (src, dst)) = (self.lang, self.ends());
        match number(layer, "icmpv6.type") {
            Some(3) => self.expired(number(layer, "icmpv6.code")),
            Some(128) => self.ping(),
            Some(129) => self.pong(),
            Some(133) => say!(
                lang,
                "{src} asks the routers of the local network to introduce themselves (ICMPv6).",
                "{src} demande aux routeurs du réseau local de se présenter (ICMPv6).",
                "{src} pide a los routers de la red local que se presenten (ICMPv6).",
                "{src} bittet die Router im lokalen Netzwerk, sich vorzustellen (ICMPv6).",
                "{src} просит маршрутизаторы локальной сети сообщить о себе (ICMPv6)."
            ),
            Some(134) => say!(
                lang,
                "The router {src} announces the settings of the local network (ICMPv6).",
                "Le routeur {src} annonce les réglages du réseau local (ICMPv6).",
                "El router {src} anuncia la configuración de la red local (ICMPv6).",
                "Der Router {src} gibt die Einstellungen des lokalen Netzwerks bekannt (ICMPv6).",
                "Маршрутизатор {src} объявляет настройки локальной сети (ICMPv6)."
            ),
            Some(135) => match address(layer, "icmpv6.nd.ns.target_address") {
                // The unspecified address means that the sender has none yet.
                Some(target) if src == "::" => say!(
                    lang,
                    "A device checks whether the address {target} is already in use on the local network (ICMPv6).",
                    "Une machine vérifie si l'adresse {target} est déjà utilisée sur le réseau local (ICMPv6).",
                    "Un dispositivo comprueba si la dirección {target} ya se usa en la red local (ICMPv6).",
                    "Ein Gerät prüft, ob die Adresse {target} im lokalen Netzwerk schon verwendet wird (ICMPv6).",
                    "Устройство проверяет, не занят ли уже адрес {target} в локальной сети (ICMPv6)."
                ),
                Some(target) => say!(
                    lang,
                    "{src} asks which device on the local network has the address {target} (ICMPv6).",
                    "{src} demande quelle machine du réseau local possède l'adresse {target} (ICMPv6).",
                    "{src} pregunta qué dispositivo de la red local tiene la dirección {target} (ICMPv6).",
                    "{src} fragt, welches Gerät im lokalen Netzwerk die Adresse {target} hat (ICMPv6).",
                    "{src} спрашивает, у какого устройства в локальной сети адрес {target} (ICMPv6)."
                ),
                None => self.control("ICMPv6", 135),
            },
            Some(136) => match address(layer, "icmpv6.nd.na.target_address") {
                Some(target) => say!(
                    lang,
                    "{src} tells {dst} that it holds the address {target} (ICMPv6).",
                    "{src} indique à {dst} qu'il possède l'adresse {target} (ICMPv6).",
                    "{src} indica a {dst} que tiene la dirección {target} (ICMPv6).",
                    "{src} meldet an {dst}, die Adresse {target} zu besitzen (ICMPv6).",
                    "{src} отправляет на {dst} сообщение о том, что владеет адресом {target} (ICMPv6)."
                ),
                None => self.control("ICMPv6", 136),
            },
            Some(137) => self.redirect(),
            Some(value) => self.control("ICMPv6", value),
            None => self.unread_control("ICMPv6"),
        }
    }

    fn redirect(&self) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        say!(
            lang,
            "{src} advises {dst} to use another router for a destination (redirect).",
            "{src} conseille à {dst} de passer par un autre routeur pour une destination (redirection).",
            "{src} aconseja a {dst} usar otro router para un destino (redirección).",
            "{src} weist {dst} auf einen anderen Router für ein Ziel hin (Umleitung).",
            "{src} отправляет на {dst} совет использовать другой маршрутизатор для одного из адресов назначения (перенаправление)."
        )
    }

    fn ping(&self) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        say!(
            lang,
            "{src} sends a ping to {dst} to see whether it answers.",
            "{src} envoie un ping à {dst} pour voir s'il répond.",
            "{src} envía un ping a {dst} para ver si responde.",
            "{src} sendet einen Ping an {dst}, um zu sehen, ob eine Antwort kommt.",
            "{src} отправляет ping на {dst}, чтобы проверить, придёт ли ответ."
        )
    }

    fn pong(&self) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        say!(
            lang,
            "{src} answers a ping from {dst}.",
            "{src} répond à un ping envoyé par {dst}.",
            "{src} responde a un ping enviado por {dst}.",
            "{src} beantwortet einen Ping, den {dst} gesendet hat.",
            "{src} отвечает на ping, который отправил {dst}."
        )
    }

    fn undelivered(&self, reason: &str) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        say!(
            lang,
            "{src} tells {dst} that one of its packets could not be delivered: {reason}.",
            "{src} signale à {dst} qu'un de ses paquets n'a pas pu être remis\u{a0}: {reason}.",
            "{src} avisa a {dst} de que uno de sus paquetes no se pudo entregar: {reason}.",
            "{src} meldet an {dst}, dass eines der von dort gesendeten Pakete nicht zugestellt werden konnte: {reason}.",
            "{src} отправляет на {dst} сообщение о том, что один из пакетов с этого адреса не удалось доставить: {reason}."
        )
    }

    fn expired(&self, code: Option<u64>) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        if code == Some(1) {
            return say!(
                lang,
                "{src} tells {dst} that the fragments of one of its packets did not all arrive in time.",
                "{src} signale à {dst} que les fragments d'un de ses paquets ne sont pas tous arrivés à temps.",
                "{src} avisa a {dst} de que no todos los fragmentos de uno de sus paquetes llegaron a tiempo.",
                "{src} meldet an {dst}, dass nicht alle Fragmente eines von dort gesendeten Pakets rechtzeitig angekommen sind.",
                "{src} отправляет на {dst} сообщение о том, что не все фрагменты одного из пакетов с этого адреса пришли вовремя."
            );
        }
        say!(
            lang,
            "{src} tells {dst} that one of its packets crossed too many routers and was dropped. Tools such as traceroute do this on purpose to list the routers on the path.",
            "{src} signale à {dst} qu'un de ses paquets a traversé trop de routeurs et a été supprimé. Des outils comme traceroute le font exprès pour lister les routeurs du chemin.",
            "{src} avisa a {dst} de que uno de sus paquetes atravesó demasiados routers y fue descartado. Herramientas como traceroute lo hacen a propósito para listar los routers del camino.",
            "{src} meldet an {dst}, dass eines der von dort gesendeten Pakete zu viele Router durchlaufen hat und verworfen wurde. Werkzeuge wie traceroute tun das absichtlich, um die Router auf dem Weg aufzulisten.",
            "{src} отправляет на {dst} сообщение о том, что один из пакетов с этого адреса прошёл через слишком много маршрутизаторов и был отброшен. Такие инструменты, как traceroute, делают это намеренно, чтобы получить список маршрутизаторов на пути."
        )
    }

    fn control(&self, protocol: &str, kind: u64) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        say!(
            lang,
            "{src} sends a network control message to {dst} ({protocol} type {kind}).",
            "{src} envoie un message de contrôle du réseau à {dst} ({protocol} type {kind}).",
            "{src} envía un mensaje de control de red a {dst} ({protocol} tipo {kind}).",
            "{src} sendet eine Netzwerk-Steuernachricht an {dst} ({protocol} Typ {kind}).",
            "{src} отправляет служебное сетевое сообщение на {dst} ({protocol}, тип {kind})."
        )
    }

    fn unread_control(&self, protocol: &str) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        say!(
            lang,
            "{src} sends a network control message to {dst} ({protocol}).",
            "{src} envoie un message de contrôle du réseau à {dst} ({protocol}).",
            "{src} envía un mensaje de control de red a {dst} ({protocol}).",
            "{src} sendet eine Netzwerk-Steuernachricht an {dst} ({protocol}).",
            "{src} отправляет служебное сетевое сообщение на {dst} ({protocol})."
        )
    }

    /// Source and destination ports.
    fn ports(&self, layer: LayerView<'a>, src: &str, dst: &str) -> Option<(u16, u16)> {
        if layer.root().is_none() {
            return self.view.dissection().endpoints().ports;
        }
        let port = |name| number(layer, name).and_then(|value| u16::try_from(value).ok());
        port(src).zip(port(dst))
    }

    fn tcp(&self, layer: LayerView<'a>) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        let ports = self.ports(layer, "tcp.srcport", "tcp.dstport");
        let Some(flags) = number(layer, "tcp.flags") else {
            return say!(
                lang,
                "{src} sends a TCP segment to {dst}, but too little of it was read to say what it does.",
                "{src} envoie un segment TCP à {dst}, mais trop peu a été lu pour dire à quoi il sert.",
                "{src} envía un segmento TCP a {dst}, pero se leyó demasiado poco para decir qué hace.",
                "{src} sendet ein TCP-Segment an {dst}, aber es wurde zu wenig davon gelesen, um zu sagen, was es bewirkt.",
                "{src} отправляет сегмент TCP на {dst}, но прочитано слишком мало, чтобы сказать, что он делает."
            );
        };
        let named = |port: u16| match port_name(Transport::Tcp, port) {
            Some(service) => format!("{port} ({service})"),
            None => port.to_string(),
        };
        let size = number(layer, "tcp.len");
        let action = tcp_action(flags);
        let text = if action == TcpAction::Unusual {
            say!(
                lang,
                "{src} sends {dst} a TCP segment with an unusual combination of flags. Ordinary exchanges do not use it; a test tool or faulty equipment can produce it.",
                "{src} envoie à {dst} un segment TCP avec une combinaison de drapeaux inhabituelle. Les échanges ordinaires ne l'utilisent pas\u{a0}; un outil de test ou un équipement défectueux peut la produire.",
                "{src} envía a {dst} un segmento TCP con una combinación de flags poco habitual. Los intercambios normales no la usan; puede producirla una herramienta de prueba o un equipo defectuoso.",
                "{src} sendet an {dst} ein TCP-Segment mit einer ungewöhnlichen Kombination von Flags. Im normalen Datenverkehr kommt sie nicht vor; ein Testwerkzeug oder ein defektes Gerät kann sie erzeugen.",
                "{src} отправляет на {dst} сегмент TCP с необычным сочетанием флагов. При обычном обмене оно не используется; его может создать инструмент тестирования или неисправное оборудование."
            )
        } else if action == TcpAction::Reset {
            say!(
                lang,
                "{src} abruptly closes the connection with {dst} (reset). This is also the normal answer when nothing listens on the port.",
                "{src} ferme brutalement la connexion avec {dst} (reset). C'est aussi la réponse normale quand aucun programme n'écoute sur le port.",
                "{src} cierra bruscamente la conexión con {dst} (reset). También es la respuesta normal cuando ningún programa escucha en el puerto.",
                "{src} bricht die Verbindung abrupt ab und meldet das an {dst} (Reset). Das ist auch die normale Antwort, wenn kein Programm auf dem Port lauscht.",
                "{src} резко разрывает соединение и отправляет на {dst} сигнал сброса (reset). Это также обычный ответ, когда порт не слушает ни одна программа."
            )
        } else if action == TcpAction::Accept {
            let on = ports.map(|(port, _)| named(port));
            let on = on
                .map(|p| {
                    say!(
                        lang,
                        " on port {p}",
                        " sur le port {p}",
                        " en el puerto {p}",
                        " auf Port {p}",
                        " на порту {p}"
                    )
                })
                .unwrap_or_default();
            say!(
                lang,
                "{src} accepts the connection requested by {dst}{on}.",
                "{src} accepte la connexion demandée par {dst}{on}.",
                "{src} acepta la conexión solicitada por {dst}{on}.",
                "{src} nimmt die Verbindung{on} an, die {dst} angefordert hat.",
                "{src} принимает соединение{on}, которое запросил {dst}."
            )
        } else if action == TcpAction::Open {
            let on = ports.map(|(_, port)| named(port));
            let on = on
                .map(|p| {
                    say!(
                        lang,
                        " on port {p}",
                        " sur le port {p}",
                        " en el puerto {p}",
                        " auf Port {p}",
                        " на порту {p}"
                    )
                })
                .unwrap_or_default();
            say!(
                lang,
                "{src} asks to open a connection to {dst}{on}.",
                "{src} demande à ouvrir une connexion vers {dst}{on}.",
                "{src} pide abrir una conexión con {dst}{on}.",
                "{src} bittet {dst} um eine Verbindung{on}.",
                "{src} просит {dst} открыть соединение{on}."
            )
        } else if action == TcpAction::Finish {
            say!(
                lang,
                "{src} has finished sending data to {dst} and starts closing its side of the connection.",
                "{src} a fini d'envoyer des données à {dst} et commence à fermer la connexion de son côté.",
                "{src} ha terminado de enviar datos a {dst} y empieza a cerrar la conexión por su lado.",
                "{src} hat alle Daten an {dst} gesendet und beginnt, die eigene Seite der Verbindung zu schließen.",
                "{src} завершает отправку данных на {dst} и начинает закрывать соединение со своей стороны."
            )
        } else if size == Some(0) {
            say!(
                lang,
                "{src} confirms to {dst} what it has received so far. This packet carries no data.",
                "{src} confirme à {dst} ce qu'il a reçu jusqu'ici. Ce paquet ne transporte pas de données.",
                "{src} confirma a {dst} lo que ha recibido hasta ahora. Este paquete no lleva datos.",
                "{src} bestätigt an {dst}, was bisher angekommen ist. Dieses Paket enthält keine Daten.",
                "{src} отправляет на {dst} подтверждение того, что уже получено. Этот пакет не несёт данных."
            )
        } else {
            self.payload(Transport::Tcp, size, ports)
        };
        self.with_fragment_note(text)
    }

    fn udp(&self, layer: LayerView<'a>) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        let ports = self.ports(layer, "udp.srcport", "udp.dstport");
        let size = udp_size(layer, self.view);
        let text = if size == Some(0) {
            say!(
                lang,
                "{src} sends an empty UDP datagram to {dst}.",
                "{src} envoie un datagramme UDP vide à {dst}.",
                "{src} envía un datagrama UDP vacío a {dst}.",
                "{src} sendet ein leeres UDP-Datagramm an {dst}.",
                "{src} отправляет пустую датаграмму UDP на {dst}."
            )
        } else {
            self.payload(Transport::Udp, size, ports)
        };
        self.with_fragment_note(text)
    }

    /// Data that no dissector decoded: the port is a hint, and is presented as such.
    fn payload(
        &self,
        transport: Transport,
        size: Option<u64>,
        ports: Option<(u16, u16)>,
    ) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        let data = data(size, lang);
        let protocol = match transport {
            Transport::Tcp => "TCP",
            Transport::Udp => "UDP",
        };
        let Some((src_port, dst_port)) = ports else {
            return say!(
                lang,
                "{src} sends {data} over {protocol} to {dst}.",
                "{src} envoie {data} en {protocol} à {dst}.",
                "{src} envía {data} por {protocol} a {dst}.",
                "{src} sendet {data} über {protocol} an {dst}.",
                "{src} отправляет {data} по {protocol} на {dst}."
            );
        };
        // The lower port is usually the service; the other one is picked at random.
        let known = |port| port_name(transport, port).map(|service| (port, service));
        let service = known(src_port.min(dst_port)).or_else(|| known(src_port.max(dst_port)));
        let hint = match service {
            Some((port, service)) => say!(
                lang,
                " Port {port} is usually used for {service}, but the number alone does not prove it.",
                " Le port {port} est habituellement utilisé pour {service}, mais le numéro seul ne le prouve pas.",
                " El puerto {port} se usa habitualmente para {service}, pero el número por sí solo no lo demuestra.",
                " Port {port} wird normalerweise für {service} verwendet, aber die Nummer allein beweist das nicht.",
                " Порт {port} обычно используется для {service}, но сам по себе номер этого не доказывает."
            ),
            None => String::new(),
        };
        if service.is_some_and(|(port, _)| port == src_port && port != dst_port) {
            say!(
                lang,
                "{src} sends {data} over {protocol} to {dst} from port {src_port}.{hint}",
                "{src} envoie {data} en {protocol} à {dst} depuis le port {src_port}.{hint}",
                "{src} envía {data} por {protocol} a {dst} desde el puerto {src_port}.{hint}",
                "{src} sendet {data} über {protocol} von Port {src_port} an {dst}.{hint}",
                "{src} отправляет {data} по {protocol} с порта {src_port} на {dst}.{hint}"
            )
        } else {
            say!(
                lang,
                "{src} sends {data} over {protocol} to {dst} on port {dst_port}.{hint}",
                "{src} envoie {data} en {protocol} à {dst} sur le port {dst_port}.{hint}",
                "{src} envía {data} por {protocol} a {dst} en el puerto {dst_port}.{hint}",
                "{src} sendet {data} über {protocol} an {dst}, Port {dst_port}.{hint}",
                "{src} отправляет {data} по {protocol} на {dst}, порт {dst_port}.{hint}"
            )
        }
    }

    fn with_fragment_note(&self, mut text: String) -> String {
        let more = |layer: &LayerView<'a>| {
            ["ip.flags.mf", "ipv6.fraghdr.more"].iter().any(|flag| number(*layer, flag) == Some(1))
        };
        if self.layers.iter().any(more) {
            text.push_str(self.lang.pick([
                " This is only the first fragment of the packet.",
                " Ce n'est que le premier fragment du paquet.",
                " Es solo el primer fragmento del paquete.",
                " Das ist nur das erste Fragment des Pakets.",
                " Это только первый фрагмент пакета.",
            ]));
        }
        text
    }

    fn dns(&self, layer: LayerView<'a>) -> Option<String> {
        let (lang, (src, dst)) = (self.lang, self.ends());
        let message = dns_message(layer)?;
        let is_response = number(message, "dns.flags.response")? != 0;
        if number(message, "dns.flags.opcode").is_some_and(|opcode| opcode != 0) {
            return Some(say!(
                lang,
                "{src} sends a DNS management message to {dst}.",
                "{src} envoie un message de gestion DNS à {dst}.",
                "{src} envía un mensaje de gestión DNS a {dst}.",
                "{src} sendet eine DNS-Verwaltungsnachricht an {dst}.",
                "{src} отправляет служебное сообщение DNS на {dst}."
            ));
        }
        let asked = text(message, "dns.qry.name").map(|name| quote(&name, lang));
        if !is_response {
            let wanted =
                match (number(message, "dns.qry.type").map(|t| (t, dns_record_type(t))), asked) {
                    (Some((1, _)), Some(name)) => {
                        say!(
                            lang,
                            "the IPv4 address of {name}",
                            "l'adresse IPv4 de {name}",
                            "la dirección IPv4 de {name}",
                            "der IPv4-Adresse von {name}",
                            "IPv4-адрес имени {name}"
                        )
                    }
                    (Some((28, _)), Some(name)) => {
                        say!(
                            lang,
                            "the IPv6 address of {name}",
                            "l'adresse IPv6 de {name}",
                            "la dirección IPv6 de {name}",
                            "der IPv6-Adresse von {name}",
                            "IPv6-адрес имени {name}"
                        )
                    }
                    (Some((_, Some(kind))), Some(name)) => {
                        say!(
                            lang,
                            "the {kind} records of {name}",
                            "les enregistrements {kind} de {name}",
                            "los registros {kind} de {name}",
                            "den {kind}-Einträgen von {name}",
                            "записи {kind} имени {name}"
                        )
                    }
                    (_, Some(name)) => {
                        say!(
                            lang,
                            "information about {name}",
                            "des informations sur {name}",
                            "información sobre {name}",
                            "Informationen über {name}",
                            "сведения об имени {name}"
                        )
                    }
                    (_, None) => {
                        say!(
                            lang,
                            "information about a name",
                            "des informations sur un nom",
                            "información sobre un nombre",
                            "Informationen über einen Namen",
                            "сведения об имени"
                        )
                    }
                };
            return Some(say!(
                lang,
                "{src} asks {dst} for {wanted} (DNS).",
                "{src} demande à {dst} {wanted} (DNS).",
                "{src} pide a {dst} {wanted} (DNS).",
                "{src} fragt {dst} nach {wanted} (DNS).",
                "{src} отправляет на {dst} запрос: {wanted} (DNS)."
            ));
        }
        let about = asked
            .map(|name| {
                say!(
                    lang,
                    " about {name}",
                    " au sujet de {name}",
                    " sobre {name}",
                    " zu {name}",
                    " об имени {name}"
                )
            })
            .unwrap_or_default();
        let result = match dns_code(message) {
            Some(0) if number(message, "dns.flags.truncated") == Some(1) => say!(
                lang,
                " It was too long to fit, so the client should ask again over TCP.",
                " Elle était trop longue pour tenir, donc le client devrait reposer la question en TCP.",
                " Era demasiado larga para caber, así que el cliente debería repetir la pregunta por TCP.",
                " Sie war zu lang und passte nicht hinein, daher sollte der Client die Anfrage über TCP wiederholen.",
                " Он не поместился целиком, поэтому клиенту следует повторить запрос по TCP."
            ),
            Some(0) if number(message, "dns.count.answers") == Some(0) => say!(
                lang,
                " The response contains no record of the type asked for.",
                " La réponse ne contient aucun enregistrement du type demandé.",
                " La respuesta no contiene ningún registro del tipo solicitado.",
                " Die Antwort enthält keinen Eintrag des angefragten Typs.",
                " В ответе нет записей запрошенного типа."
            ),
            Some(0) => addresses_found(message, lang),
            Some(2) => {
                say!(
                    lang,
                    " The server failed to find out.",
                    " Le serveur n'a pas réussi à trouver.",
                    " El servidor no logró averiguarlo.",
                    " Der Server konnte es nicht herausfinden.",
                    " Серверу не удалось это выяснить."
                )
            }
            Some(3) => say!(
                lang,
                " This name does not exist.",
                " Ce nom n'existe pas.",
                " Este nombre no existe.",
                " Dieser Name existiert nicht.",
                " Такого имени не существует."
            ),
            Some(5) => {
                say!(
                    lang,
                    " The server refuses to answer.",
                    " Le serveur refuse de répondre.",
                    " El servidor se niega a responder.",
                    " Der Server verweigert die Antwort.",
                    " Сервер отказывается отвечать."
                )
            }
            Some(16) => say!(
                lang,
                " The server does not support the DNS extension version used (BADVERS).",
                " Le serveur ne prend pas en charge la version de l'extension DNS utilisée (BADVERS).",
                " El servidor no admite la versión de la extensión DNS utilizada (BADVERS).",
                " Der Server unterstützt die verwendete Version der DNS-Erweiterung nicht (BADVERS).",
                " Сервер не поддерживает использованную версию расширения DNS (BADVERS)."
            ),
            Some(23) => say!(
                lang,
                " The server asks to try again with the cookie it provides (BADCOOKIE), a normal step to check the client's address.",
                " Le serveur demande de recommencer avec le cookie qu'il fournit (BADCOOKIE), une étape normale pour vérifier l'adresse du client.",
                " El servidor pide volver a intentarlo con la cookie que proporciona (BADCOOKIE), un paso normal para comprobar la dirección del cliente.",
                " Der Server bittet um einen neuen Versuch mit dem mitgelieferten Cookie (BADCOOKIE), ein normaler Schritt, um die Adresse des Clients zu prüfen.",
                " Сервер просит повторить запрос с предоставленным им cookie (BADCOOKIE): это обычный шаг для проверки адреса клиента."
            ),
            Some(code) => {
                say!(
                    lang,
                    " It reports error {code}.",
                    " Elle signale l'erreur {code}.",
                    " Indica el error {code}.",
                    " Sie meldet den Fehler {code}.",
                    " Он сообщает об ошибке {code}."
                )
            }
            None => String::new(),
        };
        Some(say!(
            lang,
            "{src} sends {dst} a response{about} (DNS).{result}",
            "{src} envoie à {dst} une réponse{about} (DNS).{result}",
            "{src} envía a {dst} una respuesta{about} (DNS).{result}",
            "{src} sendet an {dst} eine Antwort{about} (DNS).{result}",
            "{src} отправляет на {dst} ответ{about} (DNS).{result}"
        ))
    }

    fn dhcp(&self, layer: LayerView<'a>) -> Option<String> {
        let lang = self.lang;
        let device = match address(layer, "dhcp.hw.mac_addr") {
            Some(mac) => say!(
                lang,
                "The device {mac}",
                "La machine {mac}",
                "El dispositivo {mac}",
                "Das Gerät {mac}",
                "Устройство {mac}"
            ),
            None => {
                say!(lang, "A device", "Une machine", "Un dispositivo", "Ein Gerät", "Устройство")
            }
        };
        let your = known_address(layer, "dhcp.ip.your");
        // The source address may be the one of a relay.
        let server = match address(layer, "dhcp.option.dhcp_server_id") {
            Some(ip) => say!(
                lang,
                "The DHCP server {ip}",
                "Le serveur DHCP {ip}",
                "El servidor DHCP {ip}",
                "Der DHCP-Server {ip}",
                "DHCP-сервер {ip}"
            ),
            None => say!(
                lang,
                "A DHCP server",
                "Un serveur DHCP",
                "Un servidor DHCP",
                "Ein DHCP-Server",
                "DHCP-сервер"
            ),
        };
        let given = match your {
            Some(ip) => say!(
                lang,
                "the address {ip}",
                "l'adresse {ip}",
                "la dirección {ip}",
                "die Adresse {ip}",
                "адрес {ip}"
            ),
            None => {
                say!(lang, "an address", "une adresse", "una dirección", "eine Adresse", "адрес")
            }
        };
        let mut text = match number(layer, "dhcp.option.dhcp")? {
            1 => say!(
                lang,
                "{device} looks for a DHCP server that can give it an address.",
                "{device} cherche un serveur DHCP capable de lui donner une adresse.",
                "{device} busca un servidor DHCP que pueda darle una dirección.",
                "{device} sucht einen DHCP-Server, der ihm eine Adresse geben kann.",
                "{device} ищет DHCP-сервер, который может выдать ему адрес."
            ),
            2 => say!(
                lang,
                "{server} offers {given} to a device.",
                "{server} propose {given} à une machine.",
                "{server} ofrece {given} a un dispositivo.",
                "{server} bietet einem Gerät {given} an.",
                "{server} предлагает устройству {given}."
            ),
            3 => match address(layer, "dhcp.option.requested_ip_address") {
                Some(ip) => say!(
                    lang,
                    "{device} asks to use the address {ip} (DHCP).",
                    "{device} demande à utiliser l'adresse {ip} (DHCP).",
                    "{device} pide usar la dirección {ip} (DHCP).",
                    "{device} bittet darum, die Adresse {ip} verwenden zu dürfen (DHCP).",
                    "{device} просит разрешения использовать адрес {ip} (DHCP)."
                ),
                None => say!(
                    lang,
                    "{device} asks to use an address or to keep the one it has (DHCP).",
                    "{device} demande à utiliser une adresse ou à garder la sienne (DHCP).",
                    "{device} pide usar una dirección o conservar la que tiene (DHCP).",
                    "{device} bittet darum, eine Adresse verwenden oder die bisherige behalten zu dürfen (DHCP).",
                    "{device} просит разрешения использовать адрес или сохранить имеющийся (DHCP)."
                ),
            },
            4 => say!(
                lang,
                "{device} declines the address it was given, because it seems already in use (DHCP).",
                "{device} refuse l'adresse reçue, car elle semble déjà utilisée (DHCP).",
                "{device} rechaza la dirección recibida, porque parece que ya está en uso (DHCP).",
                "{device} lehnt die erhaltene Adresse ab, weil sie anscheinend schon verwendet wird (DHCP).",
                "{device} отказывается от выданного адреса, потому что он, похоже, уже занят (DHCP)."
            ),
            // The answer to an "inform" gives settings without an address.
            5 if your.is_none() => say!(
                lang,
                "{server} sends network settings to a device.",
                "{server} envoie des réglages réseau à une machine.",
                "{server} envía la configuración de red a un dispositivo.",
                "{server} sendet Netzwerkeinstellungen an ein Gerät.",
                "{server} отправляет устройству сетевые настройки."
            ),
            5 => say!(
                lang,
                "{server} confirms {given} to a device.",
                "{server} confirme {given} à une machine.",
                "{server} confirma {given} a un dispositivo.",
                "{server} bestätigt einem Gerät {given}.",
                "{server} подтверждает устройству {given}."
            ),
            6 => say!(
                lang,
                "{server} refuses the address a device asked for.",
                "{server} refuse l'adresse demandée par une machine.",
                "{server} rechaza la dirección que pidió un dispositivo.",
                "{server} lehnt die Adresse ab, um die ein Gerät gebeten hat.",
                "{server} отказывает устройству в запрошенном адресе."
            ),
            7 => say!(
                lang,
                "{device} gives its address back (DHCP).",
                "{device} rend son adresse (DHCP).",
                "{device} devuelve su dirección (DHCP).",
                "{device} gibt seine Adresse zurück (DHCP).",
                "{device} возвращает свой адрес (DHCP)."
            ),
            8 => say!(
                lang,
                "{device} already has an address and only asks for network settings (DHCP).",
                "{device} a déjà une adresse et demande seulement des réglages réseau (DHCP).",
                "{device} ya tiene una dirección y solo pide la configuración de red (DHCP).",
                "{device} hat schon eine Adresse und fragt nur nach Netzwerkeinstellungen (DHCP).",
                "{device} уже имеет адрес и запрашивает только сетевые настройки (DHCP)."
            ),
            _ => return None,
        };
        if let Some(relay) = known_address(layer, "dhcp.ip.relay") {
            text.push_str(&say!(
                lang,
                " The exchange goes through the relay {relay}.",
                " L'échange passe par le relais {relay}.",
                " El intercambio pasa por el relay {relay}.",
                " Der Austausch läuft über das Relay {relay}.",
                " Обмен идёт через ретранслятор {relay}."
            ));
        }
        Some(text)
    }

    fn http(&self, layer: LayerView<'a>) -> Option<String> {
        let (lang, (src, dst)) = (self.lang, self.ends());
        if let Some(code) = number(layer, "http.response.code") {
            if code == 101 {
                return Some(say!(
                    lang,
                    "{src} agrees with {dst} to switch from HTTP to another protocol, such as WebSocket (code 101).",
                    "{src} accepte, à la demande de {dst}, de passer de HTTP à un autre protocole, comme WebSocket (code 101).",
                    "{src} acepta, a petición de {dst}, pasar de HTTP a otro protocolo, como WebSocket (código 101).",
                    "{src} sendet an {dst} die Zustimmung, von HTTP zu einem anderen Protokoll wie WebSocket zu wechseln (Code 101).",
                    "{src} отправляет на {dst} согласие перейти с HTTP на другой протокол, например WebSocket (код 101)."
                ));
            }
            let meaning = match code {
                100..=199 => lang.pick([
                    "in progress",
                    "en cours",
                    "en curso",
                    "in Bearbeitung",
                    "в процессе",
                ]),
                200..=299 => lang.pick(["success", "succès", "éxito", "Erfolg", "успех"]),
                304 => lang.pick([
                    "not modified",
                    "non modifié",
                    "no modificado",
                    "nicht geändert",
                    "не изменено",
                ]),
                300..=399 => lang.pick([
                    "redirect",
                    "redirection",
                    "redirección",
                    "Weiterleitung",
                    "перенаправление",
                ]),
                401 => lang.pick([
                    "authentication required",
                    "authentification requise",
                    "autenticación necesaria",
                    "Anmeldung erforderlich",
                    "требуется аутентификация",
                ]),
                403 => lang.pick([
                    "access denied",
                    "accès refusé",
                    "acceso denegado",
                    "Zugriff verweigert",
                    "доступ запрещён",
                ]),
                404 => lang.pick([
                    "not found",
                    "introuvable",
                    "no encontrado",
                    "nicht gefunden",
                    "не найдено",
                ]),
                400..=499 => lang.pick([
                    "problem with the request",
                    "problème dans la requête",
                    "problema en la petición",
                    "Problem mit der Anfrage",
                    "проблема с запросом",
                ]),
                500..=599 => lang.pick([
                    "server failure",
                    "panne du serveur",
                    "fallo del servidor",
                    "Serverfehler",
                    "сбой сервера",
                ]),
                _ => lang.pick([
                    "unknown code",
                    "code inconnu",
                    "código desconocido",
                    "unbekannter Code",
                    "неизвестный код",
                ]),
            };
            return Some(say!(
                lang,
                "{src} answers a web request from {dst} with code {code}, {meaning} (HTTP).",
                "{src} répond à une requête web envoyée par {dst} avec le code {code}, {meaning} (HTTP).",
                "{src} responde a una petición web enviada por {dst} con el código {code}, {meaning} (HTTP).",
                "{src} beantwortet eine Webanfrage, die {dst} gesendet hat, mit dem Code {code}: {meaning} (HTTP).",
                "{src} отвечает на веб-запрос, который отправил {dst}, с кодом {code}: {meaning} (HTTP)."
            ));
        }
        let method = quoted(layer, "http.request.method", lang)?;
        let resource = quoted(layer, "http.request.uri", lang)
            .map(|uri| {
                say!(
                    lang,
                    " for {uri}",
                    " pour {uri}",
                    " para {uri}",
                    " zur Ressource {uri}",
                    " к ресурсу {uri}"
                )
            })
            .unwrap_or_default();
        let site = quoted(layer, "http.host", lang)
            .map(|host| {
                say!(
                    lang,
                    " on the site {host}",
                    " sur le site {host}",
                    " en el sitio {host}",
                    " für die Website {host}",
                    " для сайта {host}"
                )
            })
            .unwrap_or_default();
        Some(say!(
            lang,
            "{src} sends the web request {method} to {dst}{resource}{site} (HTTP).",
            "{src} envoie la requête web {method} à {dst}{resource}{site} (HTTP).",
            "{src} envía la petición web {method} a {dst}{resource}{site} (HTTP).",
            "{src} sendet die Webanfrage {method} an {dst}{resource}{site} (HTTP).",
            "{src} отправляет на {dst} веб-запрос {method}{resource}{site} (HTTP)."
        ))
    }

    fn tls(&self, layer: LayerView<'a>) -> Option<String> {
        let (lang, (src, dst)) = (self.lang, self.ends());
        Some(match number(layer, "tls.handshake.type") {
            Some(1) if may_hide_site(layer) => {
                let site = quoted(layer, "tls.handshake.extensions_server_name", lang)
                    .map(|name| say!(lang, " It announces the name {name}, but the real site may be hidden (ECH, which browsers also imitate when they hide nothing).", " Il annonce le nom {name}, mais le vrai site peut être masqué (ECH, que les navigateurs imitent aussi quand ils ne masquent rien).", " Anuncia el nombre {name}, pero el sitio real puede estar oculto (ECH, que los navegadores también imitan cuando no ocultan nada).", " Angegeben ist der Name {name}, aber die echte Website kann verborgen sein (ECH, das Browser auch nachahmen, wenn sie nichts verbergen).", " Указано имя {name}, но настоящий сайт может быть скрыт (ECH; браузеры имитируют его и тогда, когда ничего не скрывают)."))
                    .unwrap_or_default();
                say!(
                    lang,
                    "{src} asks {dst} to start an encrypted session (TLS).{site}",
                    "{src} demande à {dst} d'ouvrir une session chiffrée (TLS).{site}",
                    "{src} pide a {dst} iniciar una sesión cifrada (TLS).{site}",
                    "{src} bittet {dst}, eine verschlüsselte Sitzung zu beginnen (TLS).{site}",
                    "{src} просит {dst} начать зашифрованный сеанс (TLS).{site}"
                )
            }
            Some(1) => {
                let site = quoted(layer, "tls.handshake.extensions_server_name", lang)
                    .map(|name| {
                        say!(
                            lang,
                            " for the site {name}",
                            " pour le site {name}",
                            " para el sitio {name}",
                            " für die Website {name}",
                            " для сайта {name}"
                        )
                    })
                    .unwrap_or_default();
                say!(
                    lang,
                    "{src} asks {dst} to start an encrypted session{site} (TLS).",
                    "{src} demande à {dst} d'ouvrir une session chiffrée{site} (TLS).",
                    "{src} pide a {dst} iniciar una sesión cifrada{site} (TLS).",
                    "{src} bittet {dst}, eine verschlüsselte Sitzung{site} zu beginnen (TLS).",
                    "{src} просит {dst} начать зашифрованный сеанс{site} (TLS)."
                )
            }
            Some(2) => say!(
                lang,
                "{src} answers {dst} and chooses the encryption settings of the session (TLS).",
                "{src} répond à {dst} et choisit les réglages de chiffrement de la session (TLS).",
                "{src} responde a {dst} y elige los ajustes de cifrado de la sesión (TLS).",
                "{src} sendet eine Antwort an {dst} und wählt die Verschlüsselungseinstellungen der Sitzung (TLS).",
                "{src} отправляет ответ на {dst} и выбирает параметры шифрования сеанса (TLS)."
            ),
            Some(_) => self.tls_setup(),
            None => match number(layer, "tls.record.content_type")? {
                20 | 22 => self.tls_setup(),
                21 => self.tls_alert(layer),
                23 => say!(
                    lang,
                    "{src} sends encrypted data to {dst} (TLS). It cannot be read without the keys of the session.",
                    "{src} envoie des données chiffrées à {dst} (TLS). Elles sont illisibles sans les clés de la session.",
                    "{src} envía datos cifrados a {dst} (TLS). No se pueden leer sin las claves de la sesión.",
                    "{src} sendet verschlüsselte Daten an {dst} (TLS). Ohne die Schlüssel der Sitzung sind sie nicht lesbar.",
                    "{src} отправляет зашифрованные данные на {dst} (TLS). Без ключей сеанса их нельзя прочитать."
                ),
                _ => {
                    say!(
                        lang,
                        "{src} sends a TLS message to {dst}.",
                        "{src} envoie un message TLS à {dst}.",
                        "{src} envía un mensaje TLS a {dst}.",
                        "{src} sendet eine TLS-Nachricht an {dst}.",
                        "{src} отправляет сообщение TLS на {dst}."
                    )
                }
            },
        })
    }

    fn tls_alert(&self, layer: LayerView<'a>) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        match number(layer, "tls.alert_message.desc") {
            Some(0) => say!(
                lang,
                "{src} tells {dst} that it ends the encrypted session normally (TLS).",
                "{src} indique à {dst} qu'il termine normalement la session chiffrée (TLS).",
                "{src} indica a {dst} que termina la sesión cifrada con normalidad (TLS).",
                "{src} meldet an {dst} das normale Ende der verschlüsselten Sitzung (TLS).",
                "{src} отправляет на {dst} сообщение об обычном завершении зашифрованного сеанса (TLS)."
            ),
            Some(reason) => say!(
                lang,
                "{src} reports a problem in the encrypted session to {dst} (TLS alert {reason}).",
                "{src} signale à {dst} un problème dans la session chiffrée (alerte TLS {reason}).",
                "{src} avisa a {dst} de un problema en la sesión cifrada (alerta TLS {reason}).",
                "{src} meldet an {dst} ein Problem in der verschlüsselten Sitzung (TLS-Alert {reason}).",
                "{src} отправляет на {dst} сообщение о проблеме в зашифрованном сеансе (предупреждение TLS {reason})."
            ),
            None => say!(
                lang,
                "{src} sends {dst} a TLS alert that cannot be read. It is often just the normal end of the session.",
                "{src} envoie à {dst} une alerte TLS illisible. C'est souvent la fin normale de la session.",
                "{src} envía a {dst} una alerta TLS que no se puede leer. A menudo es solo el final normal de la sesión.",
                "{src} sendet an {dst} einen TLS-Alert, der nicht lesbar ist. Oft ist es nur das normale Ende der Sitzung.",
                "{src} отправляет на {dst} предупреждение TLS, которое нельзя прочитать. Часто это просто обычное завершение сеанса."
            ),
        }
    }

    fn tls_setup(&self) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        say!(
            lang,
            "{src} continues setting up the encrypted session with {dst} (TLS).",
            "{src} poursuit la mise en place de la session chiffrée avec {dst} (TLS).",
            "{src} sigue estableciendo la sesión cifrada con {dst} (TLS).",
            "{src} sendet an {dst} eine weitere Nachricht zum Aufbau der verschlüsselten Sitzung (TLS).",
            "{src} отправляет на {dst} очередное сообщение для установки зашифрованного сеанса (TLS)."
        )
    }

    fn quic(&self, layer: LayerView<'a>) -> String {
        let (lang, (src, dst)) = (self.lang, self.ends());
        let site = quoted(layer, "tls.handshake.extensions_server_name", lang)
            .map(|name| {
                say!(
                    lang,
                    " for the site {name}",
                    " pour le site {name}",
                    " para el sitio {name}",
                    " für die Website {name}",
                    " для сайта {name}"
                )
            })
            .unwrap_or_default();
        // The numbers of the packet types depend on the version.
        let version = number(layer, "quic.version");
        match (version, number(layer, "quic.long.packet_type")) {
            (Some(1), Some(0)) if !site.is_empty() => say!(
                lang,
                "{src} asks {dst} to open an encrypted connection{site} (QUIC).",
                "{src} demande à {dst} d'ouvrir une connexion chiffrée{site} (QUIC).",
                "{src} pide a {dst} abrir una conexión cifrada{site} (QUIC).",
                "{src} bittet {dst}, eine verschlüsselte Verbindung{site} zu öffnen (QUIC).",
                "{src} просит {dst} открыть зашифрованное соединение{site} (QUIC)."
            ),
            (Some(1), Some(1)) => say!(
                lang,
                "{src} sends encrypted data to {dst} while the connection is still opening (QUIC).",
                "{src} envoie des données chiffrées à {dst} alors que la connexion est encore en cours d'ouverture (QUIC).",
                "{src} envía datos cifrados a {dst} mientras la conexión aún se está abriendo (QUIC).",
                "{src} sendet verschlüsselte Daten an {dst}, während die Verbindung noch aufgebaut wird (QUIC).",
                "{src} отправляет зашифрованные данные на {dst}, пока соединение ещё устанавливается (QUIC)."
            ),
            (Some(1), Some(3)) => say!(
                lang,
                "{src} asks {dst} to try again and prove its address (QUIC).",
                "{src} demande à {dst} de recommencer en prouvant son adresse (QUIC).",
                "{src} pide a {dst} que vuelva a intentarlo y demuestre su dirección (QUIC).",
                "{src} bittet {dst}, es erneut zu versuchen und dabei die eigene Adresse zu bestätigen (QUIC).",
                "{src} просит {dst} повторить попытку и подтвердить свой адрес (QUIC)."
            ),
            (Some(0), _) => say!(
                lang,
                "{src} tells {dst} which versions of QUIC it accepts.",
                "{src} indique à {dst} les versions de QUIC qu'il accepte.",
                "{src} indica a {dst} qué versiones de QUIC acepta.",
                "{src} sendet an {dst} die Liste der akzeptierten QUIC-Versionen.",
                "{src} отправляет на {dst} список поддерживаемых версий QUIC."
            ),
            (Some(_), _) => say!(
                lang,
                "{src} is setting up an encrypted connection with {dst} (QUIC).",
                "{src} établit une connexion chiffrée avec {dst} (QUIC).",
                "{src} está estableciendo una conexión cifrada con {dst} (QUIC).",
                "{src} und {dst} bauen eine verschlüsselte Verbindung auf (QUIC).",
                "{src} и {dst} устанавливают зашифрованное соединение (QUIC)."
            ),
            (None, _) => say!(
                lang,
                "{src} sends encrypted data to {dst} (QUIC).",
                "{src} envoie des données chiffrées à {dst} (QUIC).",
                "{src} envía datos cifrados a {dst} (QUIC).",
                "{src} sendet verschlüsselte Daten an {dst} (QUIC).",
                "{src} отправляет зашифрованные данные на {dst} (QUIC)."
            ),
        }
    }
}

/// Addresses present in a DNS response, as a sentence. Empty if there are none.
fn addresses_found(message: FieldRef<'_>, lang: Lang) -> String {
    let mut found = dns_addresses(message).map(|address| address.to_string());
    let mut list = found.by_ref().take(MAX_ADDRESSES).collect::<Vec<_>>().join(", ");
    if list.is_empty() {
        return String::new();
    }
    if found.next().is_some() {
        list.push_str(", …");
    }
    say!(
        lang,
        " Addresses in the response: {list}.",
        " Adresses dans la réponse\u{a0}: {list}.",
        " Direcciones en la respuesta: {list}.",
        " Adressen in der Antwort: {list}.",
        " Адреса в ответе: {list}."
    )
}
