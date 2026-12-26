use crate::{
    FileArgs, ListArgs,
    error::Error,
    input::{self, Source},
    render::{self, Output, Row, Summary, WARNING},
};
use octetry_capfile::{PcapWriter, PcapngWriter, TimestampPrecision};
use octetry_core::{
    CapturedPacket, DissectionView, DissectorRegistry, FieldSpec, FieldValue, PacketStatus,
    Severity, Timestamp, is_unsafe_char,
};
use octetry_filter::Filter;
use serde_json::{Map, Value, json};
use std::{
    fmt::Write as _,
    fs::File,
    io::{BufWriter, Write},
    ops::ControlFlow,
    path::Path,
};

/// A field name of the command line, and the fields it stands for.
struct Column {
    name: String,
    specs: Vec<&'static FieldSpec>,
}

enum Mode {
    Table,
    Columns(Vec<Column>),
    Json(Vec<Column>),
    Save(Target),
}

/// Destination of saved packets. The format follows the file extension.
enum Target {
    Pcapng(PcapngWriter<BufWriter<File>>),
    /// Created with the first packet, which gives the link type of the file.
    Pcap(Option<BufWriter<File>>, Option<PcapWriter<BufWriter<File>>>),
}

impl Target {
    /// Never replaces a file.
    fn create(path: &Path) -> Result<Self, Error> {
        let create = |source| Error::Create { path: path.to_owned(), source };
        let file = BufWriter::new(File::create_new(path).map_err(create)?);
        Ok(if path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("pcap")) {
            Self::Pcap(Some(file), None)
        } else {
            Self::Pcapng(PcapngWriter::new(file)?)
        })
    }
    fn write(&mut self, packet: CapturedPacket<'_>) -> Result<(), Error> {
        match self {
            Self::Pcapng(writer) => writer.write_packet(packet)?,
            Self::Pcap(file, writer) => {
                if let Some(file) = file.take() {
                    *writer = Some(PcapWriter::new(file, packet.metadata.link_type)?);
                }
                if let Some(writer) = writer {
                    writer.write_packet(packet)?;
                }
            }
        }
        Ok(())
    }
    /// Packets whose time had to be changed.
    fn clamped(&self) -> u64 {
        match self {
            Self::Pcapng(writer) => writer.clamped(),
            // This writer refuses them.
            Self::Pcap(..) => 0,
        }
    }
    fn flush(&mut self) -> Result<(), Error> {
        match self {
            Self::Pcapng(writer) => writer.flush()?,
            Self::Pcap(_, Some(writer)) => writer.flush()?,
            Self::Pcap(Some(file), None) => {
                // No packet: the file still has to be a valid capture. Ethernet is a guess.
                let mut empty = PcapWriter::new(file, octetry_core::LinkType(1))?;
                empty.flush()?;
            }
            Self::Pcap(None, None) => {}
        }
        Ok(())
    }
}

/// Prints or saves the packets that pass the filter.
pub(crate) struct List {
    filter: Option<Filter>,
    mode: Mode,
    out: Output,
    precision: TimestampPrecision,
    start: Option<Timestamp>,
    summary: Summary,
    info: String,
}

impl List {
    pub(crate) fn new(
        args: &ListArgs,
        registry: &DissectorRegistry,
        precision: TimestampPrecision,
    ) -> Result<Self, Error> {
        let compile = |text: &String| {
            Filter::compile(text, registry).map_err(|error| Error::Filter(error.render(text)))
        };
        let filter = args.filter.as_ref().map(compile).transpose()?;
        let columns = args.fields.iter().map(|name| column(name, registry));
        let columns = columns.collect::<Result<Vec<_>, _>>()?;
        let mode = if let Some(path) = &args.write {
            Mode::Save(Target::create(path)?)
        } else if args.json {
            Mode::Json(columns)
        } else if columns.is_empty() {
            Mode::Table
        } else {
            Mode::Columns(columns)
        };
        let mut out = Output::stdout();
        match &mode {
            Mode::Table => render::header(&mut out, precision)?,
            Mode::Columns(columns) => {
                let names: Vec<_> = columns.iter().map(|column| column.name.as_str()).collect();
                writeln!(out.writer, "{}", names.join("\t"))?;
            }
            Mode::Json(_) | Mode::Save(_) => {}
        }
        let (start, summary, info) = (None, Summary::default(), String::new());
        Ok(Self { filter, mode, out, precision, start, summary, info })
    }

    /// Tells whether the packet passed the filter.
    pub(crate) fn packet(
        &mut self,
        packet: CapturedPacket<'_>,
        view: DissectionView<'_>,
    ) -> Result<bool, Error> {
        // Times stay relative to the first packet of the capture, shown or not.
        let start = *self.start.get_or_insert(packet.metadata.timestamp);
        if self.filter.as_ref().is_some_and(|filter| !filter.matches(&packet, view)) {
            return Ok(false);
        }
        self.summary.add(view.dissection());
        self.info.clear();
        match &mut self.mode {
            Mode::Table => {
                let precision = self.precision;
                let row = Row { packet: &packet.metadata, start, precision, view };
                render::row(&mut self.out, row, &mut self.info)?;
            }
            Mode::Columns(columns) => {
                for (i, column) in columns.iter().enumerate() {
                    if i > 0 {
                        write!(self.out.writer, "\t")?;
                    }
                    let values = values(column, view).map(|value| plain(&value));
                    write!(self.out.writer, "{}", values.collect::<Vec<_>>().join(","))?;
                }
                writeln!(self.out.writer)?;
            }
            Mode::Json(columns) => {
                let line = json(packet, view, columns, &mut self.info);
                writeln!(self.out.writer, "{}", escape_json(&line.to_string()))?;
            }
            Mode::Save(target) => target.write(packet)?,
        }
        Ok(true)
    }

    pub(crate) fn flush(&mut self) -> Result<(), Error> {
        if let Mode::Save(target) = &mut self.mode {
            target.flush()?;
        }
        Ok(self.out.flush()?)
    }

    pub(crate) fn finish(mut self) -> Result<(), Error> {
        self.flush()?;
        if let Mode::Save(target) = &self.mode
            && target.clamped() > 0
        {
            let count = target.clamped();
            let noun = if count == 1 { "packet" } else { "packets" };
            anstream::eprintln!(
                "{WARNING}warning:{WARNING:#} {count} {noun} had a time this format cannot hold: the nearest possible time was saved"
            );
        }
        drop(self.out);
        Ok(render::summary(&self.summary)?)
    }
}

pub(crate) fn read(file: &FileArgs, args: &ListArgs) -> Result<(), Error> {
    let engine = input::engine()?;
    let mut source = Source::open(file)?;
    let is_pipe = source.is_pipe;
    let mut list = List::new(args, engine.registry(), source.precision())?;
    // Owns `list`, so that the file is closed when this returns.
    let run = move || {
        let end = source.each(&engine, |packet, view| {
            if list.packet(packet, view)? && is_pipe {
                list.flush()?;
            }
            Ok(ControlFlow::Continue(()))
        })?;
        list.finish()?;
        Ok(end)
    };
    let result = run();
    if let (Err(Error::Save(_)), Some(path)) = (&result, &args.write) {
        discard(path, is_pipe);
    }
    result?
}

/// Deals with the incomplete file left by a failed save. It is ours: saving never replaces a
/// file.
fn discard(path: &Path, is_only_copy: bool) {
    let path_text = path.display();
    if is_only_copy {
        // What came through a pipe cannot be read again.
        anstream::eprintln!("warning: {path_text} is incomplete");
    } else if let Err(error) = std::fs::remove_file(path) {
        anstream::eprintln!("warning: {path_text} is incomplete and cannot be deleted: {error}");
    }
}

fn column(name: &str, registry: &DissectorRegistry) -> Result<Column, Error> {
    let name = name.trim();
    let is_named = |known: &&str| known.eq_ignore_ascii_case(name);
    let specs =
        registry.fields().filter(|spec| is_named(&spec.name) || spec.aliases.iter().any(is_named));
    let specs: Vec<_> = specs.collect();
    if specs.is_empty() {
        return Err(Error::Field(name.to_owned()));
    }
    Ok(Column { name: name.to_owned(), specs })
}

/// Values of a column, in packet order.
fn values<'a>(column: &'a Column, view: DissectionView<'a>) -> impl Iterator<Item = Value> {
    let mut found: Vec<_> = column.specs.iter().flat_map(|spec| view.find(spec)).collect();
    found.sort_by_key(|field| field.id().index());
    found.into_iter().map(|field| value(field.spec(), field.value()))
}

fn value(spec: &FieldSpec, value: FieldValue<'_>) -> Value {
    match value {
        // A protocol or a group has no value: it is there.
        FieldValue::None => Value::Bool(true),
        FieldValue::Unavailable => Value::Null,
        FieldValue::Bool(value) => value.into(),
        FieldValue::Unsigned(value) => value.into(),
        FieldValue::Signed(value) => value.into(),
        FieldValue::Str(text) => text.into(),
        FieldValue::Bytes(bytes) => {
            bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>().into()
        }
        other => octetry_analysis::display_value(spec, other).into(),
    }
}

/// One cell: neither a tab, a line break nor an escape code may come from the network.
fn plain(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => render::escaped(text),
        other => other.to_string(),
    }
}

/// JSON only escapes the characters below U+0020. The other unsafe ones are escaped too: they
/// can only be inside strings, whose value does not change.
fn escape_json(json: &str) -> String {
    let mut safe = String::with_capacity(json.len());
    for c in json.chars() {
        if is_unsafe_char(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                // Writing to a `String` cannot fail.
                let _ = write!(safe, "\\u{unit:04x}");
            }
        } else {
            safe.push(c);
        }
    }
    safe
}

fn json(
    packet: CapturedPacket<'_>,
    view: DissectionView<'_>,
    columns: &[Column],
    info: &mut String,
) -> Value {
    let dissection = view.dissection();
    let (addresses, ports) = (dissection.endpoints().addresses, dissection.endpoints().ports);
    let problems = dissection.diagnostics().iter().map(|diagnostic| {
        json!({
            "severity": match diagnostic.kind.severity() {
                Severity::Note => "note",
                Severity::Warning => "warning",
                Severity::Error => "error",
            },
            "protocol": diagnostic.protocol.map(|protocol| protocol.spec().short_name),
            "text": diagnostic.kind.to_string(),
            "start": diagnostic.range.start(),
            "end": diagnostic.range.end(),
        })
    });
    let layers = view.layers().map(|layer| layer.protocol().spec().root.name);
    let last = view.layers().next_back();
    if let Some(layer) = last {
        // Writing to a `String` only fails if a formatter does; keep what was written.
        let _ = layer.write_info(info);
    }
    let Timestamp { secs, nanos } = packet.metadata.timestamp;
    let mut line = json!({
        "number": packet.metadata.number,
        // Text, because JSON numbers cannot hold nanoseconds since 1970.
        "timestamp": format!("{secs}.{nanos:09}"),
        "source": addresses.map(|(source, _)| source.to_string()),
        "destination": addresses.map(|(_, destination)| destination.to_string()),
        "source_port": ports.map(|(source, _)| source),
        "destination_port": ports.map(|(_, destination)| destination),
        "protocol": last.map(|layer| layer.protocol().spec().short_name),
        "layers": layers.collect::<Vec<_>>(),
        "length": packet.metadata.original_len,
        "captured_length": packet.data.len(),
        "info": info,
        "status": match dissection.status() {
            PacketStatus::Complete => "complete",
            PacketStatus::Truncated => "truncated",
            PacketStatus::Malformed => "malformed",
        },
        "problems": problems.collect::<Vec<_>>(),
    });
    if !columns.is_empty() {
        let fields = columns
            .iter()
            .map(|column| (column.name.clone(), Value::Array(values(column, view).collect())));
        if let Value::Object(line) = &mut line {
            line.insert("fields".to_owned(), Value::Object(fields.collect::<Map<_, _>>()));
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes_keep_the_value() {
        let text = "é\u{7f}\u{9f}\u{202e}\u{2066}\u{e0041}\n\"\\";
        let line = escape_json(&json!({ text: text }).to_string());
        assert!(line.contains(r"é\u007f\u009f\u202e\u2066\udb40\udc41\n"), "{line}");
        assert!(!line.chars().any(is_unsafe_char));
        assert_eq!(serde_json::from_str::<Value>(&line).unwrap()[text], text);
    }
}
