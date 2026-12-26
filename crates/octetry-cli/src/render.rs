use anstream::{AutoStream, ColorChoice};
use anstyle::{AnsiColor, Style};
use octetry_analysis::{display_value, elapsed};
use octetry_capfile::TimestampPrecision;
use octetry_core::{
    Address, Dissection, DissectionView, FieldKind, FieldSpec, FieldValue, PacketMetadata,
    PacketStatus, Severity, Timestamp,
};
use std::io::{self, BufWriter, Write};

pub(crate) const ERROR: Style = AnsiColor::Red.on_default().bold();
const BUFFER_LEN: usize = 64 * 1024;
pub(crate) const MUTED: Style = Style::new().dimmed();
pub(crate) const TITLE: Style = Style::new().bold();
pub(crate) const WARNING: Style = AnsiColor::Yellow.on_default();

/// Packet counters.
#[derive(Default)]
pub(crate) struct Summary {
    pub(crate) packets: u64,
    malformed: u64,
    truncated: u64,
}

impl Summary {
    pub(crate) fn add(&mut self, dissection: &Dissection) {
        self.packets += 1;
        match dissection.status() {
            PacketStatus::Complete => {}
            PacketStatus::Truncated => self.truncated += 1,
            PacketStatus::Malformed => self.malformed += 1,
        }
    }
}

/// What a line needs.
pub(crate) struct Row<'a> {
    pub(crate) packet: &'a PacketMetadata,
    pub(crate) start: Timestamp,
    pub(crate) precision: TimestampPrecision,
    pub(crate) view: DissectionView<'a>,
}

/// Output of the packet list.
///
/// Whether to use color is decided once. Removing escape codes afterwards would split
/// every line into many small writes, which standard output flushes one by one.
pub(crate) struct Output {
    pub(crate) writer: Box<dyn Write>,
    color: bool,
}

impl Output {
    pub(crate) fn stdout() -> Self {
        let color = AutoStream::choice(&io::stdout()) != ColorChoice::Never;
        let writer: Box<dyn Write> = if color {
            Box::new(BufWriter::with_capacity(BUFFER_LEN, anstream::stdout().lock()))
        } else {
            Box::new(BufWriter::with_capacity(BUFFER_LEN, io::stdout().lock()))
        };
        Self { writer, color }
    }
    pub(crate) fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
    pub(crate) fn style(&self, style: Style) -> Style {
        if self.color { style } else { Style::new() }
    }
}

fn time_width(precision: TimestampPrecision) -> usize {
    match precision {
        TimestampPrecision::Micros => 12,
        TimestampPrecision::Nanos => 15,
    }
}

pub(crate) fn header(out: &mut Output, precision: TimestampPrecision) -> io::Result<()> {
    let title = out.style(TITLE);
    writeln!(
        out.writer,
        "{title}{:>6}  {:>time$}  {:<17}  {:<17}  {:<8}  {:>6}  Info{title:#}",
        "No.",
        "Time",
        "Source",
        "Destination",
        "Protocol",
        "Length",
        time = time_width(precision),
    )
}

/// Writes one line. `info` is a scratch buffer, expected to be empty.
pub(crate) fn row(out: &mut Output, row: Row<'_>, info: &mut String) -> io::Result<()> {
    let Row { packet, start, precision, view } = row;
    let dissection = view.dissection();
    let (src, dst) = match dissection.endpoints().addresses {
        Some((src, dst)) => (Some(src), Some(dst)),
        None => (None, None),
    };
    let last = view.layers().next_back();
    let protocol = last.map_or("-", |layer| layer.protocol().spec().short_name);
    if let Some(layer) = last {
        // Writing to a `String` only fails if a formatter does; keep what was written.
        let _ = layer.write_info(info);
    }
    let color = out.style(match protocol {
        "TCP" => AnsiColor::Cyan.on_default(),
        "UDP" => AnsiColor::Blue.on_default(),
        "DNS" | "DHCP" | "ARP" => AnsiColor::Magenta.on_default(),
        "HTTP" | "TLS" | "QUIC" => AnsiColor::Green.on_default(),
        _ => Style::new(),
    });
    let muted = out.style(MUTED);
    write!(
        out.writer,
        "{muted}{:>6}  {:>time$}{muted:#}  {:<17}  {:<17}  {color}{protocol:<8}{color:#}  {:>6}  {info}",
        packet.number,
        elapsed(start, packet.timestamp, precision),
        address(src),
        address(dst),
        packet.original_len,
        time = time_width(precision),
    )?;
    let gap = if info.is_empty() { "" } else { " " };
    // The most severe problem, the first one in case of a tie.
    let worst = dissection.diagnostics().iter().rev().max_by_key(|d| d.kind.severity());
    if let Some(diagnostic) = worst {
        let kind = diagnostic.kind;
        let (style, label) = match (kind.severity(), kind.is_incomplete()) {
            (Severity::Error, _) => (ERROR, "malformed "),
            (Severity::Warning, _) => (WARNING, ""),
            (Severity::Note, true) => (WARNING, "truncated "),
            (Severity::Note, false) => (MUTED, ""),
        };
        let origin = diagnostic.protocol.map_or("", |p| p.spec().short_name);
        let colon = if origin.is_empty() { "" } else { ": " };
        let style = out.style(style);
        write!(out.writer, "{gap}{style}[{label}{origin}{colon}{kind}]{style:#}")?;
    }
    writeln!(out.writer)
}

pub(crate) fn summary(summary: &Summary) -> io::Result<()> {
    let Summary { packets, malformed, truncated } = summary;
    let bad = if *malformed > 0 { ERROR } else { MUTED };
    let cut = if *truncated > 0 { WARNING } else { MUTED };
    let noun = if *packets == 1 { "packet" } else { "packets" };
    writeln!(
        anstream::stderr().lock(),
        "\n{TITLE}{packets} {noun}{TITLE:#}, {bad}{malformed} malformed{bad:#}, {cut}{truncated} truncated{cut:#}"
    )
}

/// Text from the network, without anything that could act on the terminal.
pub(crate) fn escaped(text: &str) -> String {
    let spec = const { &FieldSpec::new("", "", FieldKind::Text) };
    display_value(spec, FieldValue::Str(text))
}

fn address(address: Option<Address>) -> String {
    address.map_or_else(|| "-".to_owned(), |a| a.to_string())
}
