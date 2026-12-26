use crate::{
    FileArgs,
    error::Error,
    input::{self, Source},
    render::{ERROR, MUTED, Output, TITLE, WARNING},
};
use octetry_analysis::{display_value, elapsed};
use octetry_capfile::TimestampPrecision;
use octetry_core::{CapturedPacket, DissectionView, FieldRef, Severity, Timestamp};
use octetry_explain::{Lang, diagnostic_help, diagnostic_title, summary};
use std::{io, io::Write, ops::ControlFlow};

const LABEL_WIDTH: usize = 34;
/// The engine bounds the depth of the tree; this bound does not rely on it.
const MAX_DEPTH: usize = 32;

pub(crate) fn run(file: &FileArgs, number: u64, lang: Lang, hex: bool) -> Result<(), Error> {
    let engine = input::engine()?;
    let mut source = Source::open(file)?;
    let precision = source.precision();
    let mut out = Output::stdout();
    let (mut start, mut found) = (None, false);
    let end = source.each(&engine, |packet, view| {
        let start = *start.get_or_insert(packet.metadata.timestamp);
        if packet.metadata.number != number {
            return Ok(ControlFlow::Continue(()));
        }
        found = true;
        print(&mut out, (packet, view), (start, precision), lang)?;
        if hex {
            writeln!(out.writer)?;
            hexadecimal(&mut out, packet.data)?;
        }
        Ok(ControlFlow::Break(()))
    })?;
    out.flush()?;
    end?;
    if found { Ok(()) } else { Err(Error::Absent { what: "packet", id: number }) }
}

fn print(
    out: &mut Output,
    (packet, view): (CapturedPacket<'_>, DissectionView<'_>),
    (start, precision): (Timestamp, TimestampPrecision),
    lang: Lang,
) -> io::Result<()> {
    let (title, muted) = (out.style(TITLE), out.style(MUTED));
    let metadata = packet.metadata;
    writeln!(
        out.writer,
        "{title}{}{title:#}\n{muted}#{}  {} s  {} bytes{muted:#}",
        summary(view, lang),
        metadata.number,
        elapsed(start, metadata.timestamp, precision),
        metadata.original_len,
    )?;
    for diagnostic in view.dissection().diagnostics() {
        let style = out.style(match diagnostic.kind.severity() {
            Severity::Error => ERROR,
            Severity::Warning => WARNING,
            Severity::Note => MUTED,
        });
        let origin = diagnostic.protocol.map_or("", |protocol| protocol.spec().short_name);
        let colon = if origin.is_empty() { "" } else { ": " };
        writeln!(
            out.writer,
            "\n{style}{origin}{colon}{}{style:#}",
            diagnostic_title(&diagnostic.kind, lang)
        )?;
        writeln!(out.writer, "  {}", diagnostic_help(&diagnostic.kind, lang))?;
    }
    for layer in view.layers() {
        let range = layer.range();
        let label = layer.protocol().spec().root.label;
        writeln!(
            out.writer,
            "\n{title}{label}{title:#}  {muted}bytes {}–{}{muted:#}",
            range.start(),
            range.end()
        )?;
        if let Some(root) = layer.root() {
            fields(out, root, 1)?;
        }
    }
    Ok(())
}

fn fields(out: &mut Output, parent: FieldRef<'_>, depth: usize) -> io::Result<()> {
    if depth > MAX_DEPTH {
        return Ok(());
    }
    let muted = out.style(MUTED);
    for field in parent.children() {
        let indent = depth * 2;
        let width = LABEL_WIDTH.saturating_sub(indent);
        let (label, value) = (field.spec().label, display_value(field.spec(), field.value()));
        writeln!(
            out.writer,
            "{:indent$}{label:<width$}  {value:<28}  {muted}{}{muted:#}",
            "",
            field.spec().name
        )?;
        fields(out, field, depth + 1)?;
    }
    Ok(())
}

pub(crate) fn hexadecimal(out: &mut Output, data: &[u8]) -> io::Result<()> {
    let muted = out.style(MUTED);
    for (i, line) in data.chunks(16).enumerate() {
        let bytes: Vec<_> = line.iter().map(|byte| format!("{byte:02x}")).collect();
        let is_visible = |byte: &u8| byte.is_ascii_graphic() || *byte == b' ';
        let text = line.iter().map(|byte| if is_visible(byte) { char::from(*byte) } else { '·' });
        writeln!(
            out.writer,
            "{muted}{:06x}{muted:#}  {:<47}  {}",
            i * 16,
            bytes.join(" "),
            text.collect::<String>()
        )?;
    }
    Ok(())
}
