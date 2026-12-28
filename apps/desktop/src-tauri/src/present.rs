//! From dissected packets to what the interface displays.

use crate::dto::{Field, Layer, Level, PacketDetail, Problem, Row};
use octetry_analysis::{display_value, elapsed};
use octetry_capfile::TimestampPrecision;
use octetry_core::{
    Address, CapturedPacket, Diagnostic, DissectionView, FieldRef, Severity, Timestamp,
    is_unsafe_char,
};
use octetry_explain::{
    Lang, diagnostic_help, diagnostic_title, field_help, headline, port_name, protocol_help,
    summary,
};
use octetry_reassembly::{Endpoint, Transport};
use std::fmt::Write as _;

/// Innermost protocol recognized.
pub fn protocol(view: DissectionView<'_>) -> &'static str {
    view.layers().next_back().map_or("-", |layer| layer.protocol().spec().short_name)
}

/// Most severe diagnostic worth attention, the first one in case of a tie. A protocol that
/// octetry does not know is not a problem of the packet.
fn worst(view: DissectionView<'_>) -> Option<&Diagnostic> {
    let diagnostics = view.dissection().diagnostics().iter().rev();
    diagnostics
        .filter(|d| d.kind.severity() > Severity::Note || d.kind.is_incomplete())
        .max_by_key(|d| d.kind.severity())
}

pub fn is_problem(view: DissectionView<'_>) -> bool {
    worst(view).is_some_and(|d| d.kind.severity() > Severity::Note)
}

fn level(severity: Severity) -> Level {
    match severity {
        Severity::Note => Level::Note,
        Severity::Warning => Level::Warning,
        Severity::Error => Level::Error,
    }
}

fn address_and_port(address: Address, port: Option<u16>) -> String {
    match (address, port) {
        (Address::Ipv6(ip), Some(port)) => format!("[{ip}]:{port}"),
        (address, Some(port)) => format!("{address}:{port}"),
        (address, None) => address.to_string(),
    }
}

pub fn endpoint(endpoint: Endpoint) -> String {
    address_and_port(endpoint.address, Some(endpoint.port))
}

pub fn service(transport: Transport, port: u16) -> Option<&'static str> {
    let transport = match transport {
        Transport::TCP => octetry_explain::Transport::Tcp,
        Transport::UDP => octetry_explain::Transport::Udp,
        _ => return None,
    };
    port_name(transport, port)
}

pub fn row(
    packet: &CapturedPacket<'_>,
    view: DissectionView<'_>,
    first: Timestamp,
    precision: TimestampPrecision,
    lang: Lang,
) -> Row {
    let endpoints = view.dissection().endpoints();
    let (source, destination) = endpoints.addresses.unzip();
    let (from, to) = endpoints.ports.unzip();
    let show = |address: Option<Address>, port| {
        address.map_or_else(|| "–".to_owned(), |address| address_and_port(address, port))
    };
    let mut info = String::new();
    if let Some(layer) = view.layers().next_back() {
        // Writing to a `String` only fails if a formatter does; keep what was written.
        let _ = layer.write_info(&mut info);
    }
    let worst = worst(view);
    Row {
        number: packet.metadata.number,
        time: elapsed(first, packet.metadata.timestamp, precision),
        source: show(source, from),
        destination: show(destination, to),
        protocol: protocol(view),
        length: packet.metadata.original_len,
        way: None,
        headline: headline(view, lang),
        info,
        severity: worst.map(|d| level(d.kind.severity())),
        problem: worst.map(|diagnostic| problem_text(diagnostic, lang)),
    }
}

fn problem_text(diagnostic: &Diagnostic, lang: Lang) -> String {
    let title = diagnostic_title(&diagnostic.kind, lang);
    match diagnostic.protocol {
        Some(protocol) if lang == Lang::Fr => {
            format!("{}\u{a0}: {title}", protocol.spec().short_name)
        }
        Some(protocol) => format!("{}: {title}", protocol.spec().short_name),
        None => title,
    }
}

pub fn detail(
    packet: &CapturedPacket<'_>,
    view: DissectionView<'_>,
    first: Timestamp,
    precision: TimestampPrecision,
    conversation: Option<u32>,
    lang: Lang,
) -> PacketDetail {
    let metadata = packet.metadata;
    let layers = view.layers().map(|layer| {
        let spec = layer.protocol().spec();
        Layer {
            name: spec.root.label,
            short: spec.short_name,
            help: protocol_help(spec.root.name, lang),
            start: layer.range().start(),
            end: layer.range().end(),
            fields: layer.root().map_or_else(Vec::new, |root| fields(root, lang, 0)),
        }
    });
    let problems = view.dissection().diagnostics().iter().map(|diagnostic| Problem {
        severity: level(diagnostic.kind.severity()),
        protocol: diagnostic.protocol.map(|protocol| protocol.spec().short_name),
        text: diagnostic_title(&diagnostic.kind, lang),
        help: diagnostic_help(&diagnostic.kind, lang),
        start: diagnostic.range.start(),
        end: diagnostic.range.end(),
    });
    let mut hex = String::with_capacity(packet.data.len() * 2);
    for byte in packet.data {
        let _ = write!(hex, "{byte:02x}");
    }
    #[expect(clippy::cast_precision_loss, reason = "display only")]
    let epoch = metadata.timestamp.secs as f64 + f64::from(metadata.timestamp.nanos) / 1e9;
    PacketDetail {
        number: metadata.number,
        time: elapsed(first, metadata.timestamp, precision),
        epoch,
        length: metadata.original_len,
        captured: packet.data.len(),
        summary: summary(view, lang),
        protocol: protocol(view),
        layers: layers.collect(),
        problems: problems.collect(),
        hex,
        conversation,
        program: None,
    }
}

/// The engine bounds the depth of the tree; this bound does not rely on it.
const MAX_DEPTH: u8 = 32;

fn fields(parent: FieldRef<'_>, lang: Lang, depth: u8) -> Vec<Field> {
    if depth >= MAX_DEPTH {
        return Vec::new();
    }
    let field = |field: FieldRef<'_>| Field {
        id: field.id().index(),
        name: field.spec().name,
        label: field.spec().label,
        value: display_value(field.spec(), field.value()),
        start: field.range().start(),
        end: field.range().end(),
        help: field_help(field.spec().name, lang),
        children: fields(field, lang, depth + 1),
    };
    parent.children().map(field).collect()
}

/// Text on one line, whatever it holds.
pub fn one_line(text: &str) -> String {
    text.replace(is_unsafe_char, "·")
}

/// Text to display, or `None` for data which is not text. Control characters are replaced.
pub fn readable(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data).replace("\r\n", "\n");
    let strange = |c: char| (is_unsafe_char(c) && !matches!(c, '\n' | '\t')) || c == '\u{fffd}';
    let count = text.chars().count();
    if text.chars().filter(|&c| strange(c)).count() * 10 > count {
        return None;
    }
    Some(text.replace(strange, "·"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_told_from_binary() {
        let text = readable("GET / HTTP/1.1\r\nHost: é\r\n".as_bytes());
        assert_eq!(text.as_deref(), Some("GET / HTTP/1.1\nHost: é\n"));
        assert_eq!(readable(&[0x17, 3, 3, 0, 0x99, 0xfe, 0x81]), None);
        // A few escape codes must not reach the screen as such.
        assert_eq!(
            readable(b"a long enough text \x1b[0m").as_deref(),
            Some("a long enough text ·[0m")
        );
        // Nor may text be reordered or overwritten.
        assert_eq!(
            readable("a long enough\r text \u{202e}".as_bytes()).as_deref(),
            Some("a long enough· text ·")
        );
    }
}
