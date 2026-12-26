//! Fields looked up by name, shared by `summary` and `headline`.

use crate::{Lang, say};
use octetry_core::{Address, FieldRef, FieldValue, LayerView, is_unsafe_char};

/// Longest name copied from a packet, in characters.
pub(crate) const MAX_NAME: usize = 80;
/// TLS extension that carries the real site name encrypted (RFC 9849).
const ENCRYPTED_CLIENT_HELLO: u64 = 0xfe0d;

/// Part of a packet in which to look for fields.
pub(crate) trait Scope<'a>: Copy {
    fn top(self) -> Option<FieldRef<'a>>;
}

impl<'a> Scope<'a> for LayerView<'a> {
    fn top(self) -> Option<FieldRef<'a>> {
        self.root()
    }
}

impl<'a> Scope<'a> for FieldRef<'a> {
    fn top(self) -> Option<FieldRef<'a>> {
        Some(self)
    }
}

/// Layers to explain. An ICMP error quotes the packet it is about: if the quoted packet
/// was dissected as further layers, they are left out.
pub(crate) fn layers<'a>(all: impl Iterator<Item = LayerView<'a>>) -> Vec<LayerView<'a>> {
    let mut layers: Vec<_> = all.collect();
    if let Some(at) = layers.iter().position(|l| matches!(name(*l), "icmp" | "icmpv6")) {
        layers.truncate(at + 1);
    }
    layers
}

pub(crate) fn name(layer: LayerView<'_>) -> &'static str {
    layer.protocol().spec().root.name
}

/// Readable fields that have this name.
fn fields<'a>(scope: impl Scope<'a>, name: &str) -> impl Iterator<Item = FieldRef<'a>> {
    let all = scope.top().into_iter().flat_map(FieldRef::descendants);
    all.filter(move |f| f.spec().name == name && f.value() != FieldValue::Unavailable)
}

pub(crate) fn field<'a>(scope: impl Scope<'a>, name: &str) -> Option<FieldRef<'a>> {
    fields(scope, name).next()
}

pub(crate) fn number<'a>(scope: impl Scope<'a>, name: &str) -> Option<u64> {
    match field(scope, name)?.value() {
        FieldValue::Unsigned(value) => Some(value),
        FieldValue::Bool(value) => Some(value.into()),
        _ => None,
    }
}

pub(crate) fn address<'a>(scope: impl Scope<'a>, name: &str) -> Option<Address> {
    address_value(field(scope, name)?)
}

fn address_value(field: FieldRef<'_>) -> Option<Address> {
    match field.value() {
        FieldValue::Mac(value) => Some(Address::Mac(value)),
        FieldValue::Ipv4(value) => Some(Address::Ipv4(value)),
        FieldValue::Ipv6(value) => Some(Address::Ipv6(value)),
        _ => None,
    }
}

/// Address other than 0.0.0.0, which stands for "none" in ARP and DHCP.
pub(crate) fn known_address<'a>(scope: impl Scope<'a>, name: &str) -> Option<Address> {
    address(scope, name).filter(|address| *address != Address::Ipv4([0; 4].into()))
}

/// Text of a field. It comes from the network: it is shortened, and characters that could
/// disturb the display are replaced. `None` if empty.
pub(crate) fn text<'a>(scope: impl Scope<'a>, name: &str) -> Option<String> {
    let text = match field(scope, name)?.value() {
        FieldValue::Str(text) => text.into(),
        // Longer than any kept character sequence, so nothing visible is lost.
        FieldValue::Bytes(bytes) => {
            String::from_utf8_lossy(bytes.get(..MAX_NAME * 4 + 4).unwrap_or(bytes))
        }
        _ => return None,
    };
    let clean: String = text
        .chars()
        .map(|c| if is_unsafe_char(c) { '\u{fffd}' } else { c })
        .take(MAX_NAME + 1)
        .collect();
    if clean.is_empty() { None } else { Some(cut(&clean, MAX_NAME)) }
}

/// At most `max` characters, plus `…` if something was removed.
pub(crate) fn cut(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", text.get(..end).unwrap_or_default()),
        None => text.to_owned(),
    }
}

/// Between quotation marks.
pub(crate) fn quote(text: &str, lang: Lang) -> String {
    say!(lang, "\"{text}\"", "«\u{a0}{text}\u{a0}»", "«{text}»", "„{text}“", "«{text}»")
}

/// What a TCP segment does, from its flags.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TcpAction {
    Open,
    Accept,
    Reset,
    Finish,
    /// Data or acknowledgment.
    Transfer,
    /// Combination that ordinary exchanges do not use.
    Unusual,
}

pub(crate) fn tcp_action(flags: u64) -> TcpAction {
    let [fin, syn, rst, ack] = [0x01, 0x02, 0x04, 0x10].map(|flag| flags & flag != 0);
    match (syn, rst, fin, ack) {
        (true, false, false, false) => TcpAction::Open,
        (true, false, false, true) => TcpAction::Accept,
        (false, true, false, _) => TcpAction::Reset,
        // Only the first segment and a reset may do without ACK (RFC 9293 section 3.10.7).
        (false, false, true, true) => TcpAction::Finish,
        (false, false, false, true) => TcpAction::Transfer,
        _ => TcpAction::Unusual,
    }
}

/// Bytes of data in a UDP datagram. The announced length is only worth repeating if
/// nothing contradicts it.
pub(crate) fn udp_size(
    layer: LayerView<'_>,
    view: octetry_core::DissectionView<'_>,
) -> Option<u64> {
    let is_doubtful = view.dissection().diagnostics().iter().any(|d| {
        d.protocol == Some(layer.protocol()) && d.kind.severity() == octetry_core::Severity::Error
    });
    number(layer, "udp.length").filter(|_| !is_doubtful)?.checked_sub(8)
}

/// Why an ICMP or ICMPv6 message says that a packet was not delivered. `None` for the
/// other messages.
pub(crate) fn undelivered_reason(layer: LayerView<'_>, lang: Lang) -> Option<&'static str> {
    let network = || {
        lang.pick([
            "network unreachable",
            "réseau injoignable",
            "red inalcanzable",
            "Netzwerk nicht erreichbar",
            "сеть недоступна",
        ])
    };
    let machine = || {
        lang.pick([
            "machine unreachable",
            "machine injoignable",
            "equipo inalcanzable",
            "Gerät nicht erreichbar",
            "устройство недоступно",
        ])
    };
    let port = || {
        lang.pick([
            "nothing listens on that port",
            "aucun programme n'écoute sur ce port",
            "ningún programa escucha en ese puerto",
            "auf diesem Port lauscht kein Programm",
            "этот порт никто не слушает",
        ])
    };
    let filtered = || {
        lang.pick([
            "a filtering rule forbids it",
            "une règle de filtrage l'interdit",
            "una regla de filtrado lo prohíbe",
            "eine Filterregel verbietet es",
            "это запрещает правило фильтрации",
        ])
    };
    let unknown = || {
        lang.pick([
            "destination unreachable",
            "destination injoignable",
            "destino inalcanzable",
            "Ziel nicht erreichbar",
            "получатель недоступен",
        ])
    };
    if name(layer) == "icmp" {
        return (number(layer, "icmp.type") == Some(3)).then(|| match number(layer, "icmp.code") {
            Some(0) => network(),
            Some(1) => machine(),
            Some(2) => lang.pick([
                "protocol not supported",
                "protocole non pris en charge",
                "protocolo no admitido",
                "Protokoll nicht unterstützt",
                "протокол не поддерживается",
            ]),
            Some(3) => port(),
            Some(4) => lang.pick([
                "it is too large and must not be split",
                "il est trop grand et ne doit pas être découpé",
                "es demasiado grande y no debe dividirse",
                "zu groß und darf nicht zerlegt werden",
                "пакет слишком велик, а делить его нельзя",
            ]),
            Some(9 | 10 | 13) => filtered(),
            _ => unknown(),
        });
    }
    match (number(layer, "icmpv6.type")?, number(layer, "icmpv6.code")) {
        (1, Some(0)) => Some(network()),
        (1, Some(1 | 5 | 6)) => Some(filtered()),
        (1, Some(3)) => Some(machine()),
        (1, Some(4)) => Some(port()),
        (1, _) => Some(unknown()),
        (2, _) => Some(lang.pick([
            "it is too large for a link on the path",
            "il est trop grand pour une liaison du chemin",
            "es demasiado grande para un enlace de la ruta",
            "zu groß für eine Verbindung auf dem Weg",
            "пакет слишком велик для канала на пути",
        ])),
        _ => None,
    }
}

/// First DNS message: a TCP segment may hold several.
pub(crate) fn dns_message(layer: LayerView<'_>) -> Option<FieldRef<'_>> {
    field(layer, "dns.message").or_else(|| layer.root())
}

/// Result of a DNS lookup, with the extension of EDNS when present.
pub(crate) fn dns_code(message: FieldRef<'_>) -> Option<u64> {
    number(message, "dns.rcode.extended").or_else(|| number(message, "dns.flags.rcode"))
}

/// Addresses that answer the question, without those of other sections: they belong to
/// other names.
pub(crate) fn dns_addresses<'a>(message: FieldRef<'a>) -> impl Iterator<Item = Address> {
    let answers = field(message, "dns.answers").into_iter().flat_map(FieldRef::descendants);
    answers.filter(|f| matches!(f.spec().name, "dns.a" | "dns.aaaa")).filter_map(address_value)
}

/// Name of a DNS record type.
pub(crate) fn dns_record_type(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        6 => "SOA",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        43 => "DS",
        48 => "DNSKEY",
        64 => "SVCB",
        65 => "HTTPS",
        257 => "CAA",
        _ => return None,
    })
}

/// True if a TLS greeting may hide the real site name.
pub(crate) fn may_hide_site(layer: LayerView<'_>) -> bool {
    fields(layer, "tls.handshake.extension.type")
        .any(|f| f.value() == FieldValue::Unsigned(ENCRYPTED_CLIENT_HELLO))
}
