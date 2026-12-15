use anstream::{AutoStream, ColorChoice};
use anstyle::{AnsiColor, Style};
use octetry_capfile::TimestampPrecision;
use octetry_core::{
    Address, Dissection, DissectionView, PacketMetadata, PacketStatus, Severity, Timestamp,
};
use std::{
    fmt::Write as _,
    io::{self, BufWriter, Write},
};

pub(crate) const ERROR: Style = AnsiColor::Red.on_default().bold();
const BUFFER_LEN: usize = 64 * 1024;
const MUTED: Style = Style::new().dimmed();
const TITLE: Style = Style::new().bold();
const WARNING: Style = AnsiColor::Yellow.on_default();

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
    writer: Box<dyn Write>,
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
    fn style(&self, style: Style) -> Style {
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

fn address(address: Option<Address>) -> String {
    address.map_or_else(|| "-".to_owned(), |a| a.to_string())
}

/// Seconds since `start`; negative if the packet is older.
fn elapsed(start: Timestamp, now: Timestamp, precision: TimestampPrecision) -> String {
    let nanos = |t: Timestamp| i128::from(t.secs) * 1_000_000_000 + i128::from(t.nanos);
    let delta = nanos(now) - nanos(start);
    let sign = if delta < 0 { "-" } else { "" };
    let delta = delta.unsigned_abs();
    let (secs, fraction) = (delta / 1_000_000_000, delta % 1_000_000_000);
    let mut text = String::new();
    let _ = match precision {
        TimestampPrecision::Micros => write!(text, "{sign}{secs}.{:06}", fraction / 1_000),
        TimestampPrecision::Nanos => write!(text, "{sign}{secs}.{fraction:09}"),
    };
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elapsed_time_can_be_negative() {
        let at = |secs, nanos| Timestamp { secs, nanos };
        let micros = TimestampPrecision::Micros;
        assert_eq!(elapsed(at(10, 0), at(11, 3_421_000), micros), "1.003421");
        assert_eq!(elapsed(at(10, 0), at(9, 500_000_000), micros), "-0.500000");
        assert_eq!(elapsed(at(1, 5), at(1, 6), TimestampPrecision::Nanos), "0.000000001");
    }
}
