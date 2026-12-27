//! HTTP/1.x messages (RFC 9112).
//!
//! Only the start line and the headers of messages that begin with the segment are
//! decoded. The body stays opaque.

use crate::support::{len32, unsigned, write_text};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
/// Lines read after the start line, the empty one included.
const MAX_HEADER_LINES: usize = 128;

/// Methods of RFC 9110, 5789 and 4918. An unknown one is not recognized as a message.
static METHODS: [&str; 16] = [
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "DELETE",
    "CONNECT",
    "OPTIONS",
    "TRACE",
    "PATCH",
    "PROPFIND",
    "PROPPATCH",
    "MKCOL",
    "COPY",
    "MOVE",
    "LOCK",
    "UNLOCK",
];

/// Request line.
pub static REQUEST_LINE: FieldSpec =
    FieldSpec::new("http.request.line", "Request Line", FieldKind::Text);
/// Method.
pub static METHOD: FieldSpec = FieldSpec::new("http.request.method", "Method", FieldKind::Text);
/// Request target.
pub static TARGET: FieldSpec = FieldSpec::new("http.request.uri", "Target", FieldKind::Text);
/// Version announced by the client.
pub static REQUEST_VERSION: FieldSpec =
    FieldSpec::new("http.request.version", "Version", FieldKind::Text);
/// Status line.
pub static STATUS_LINE: FieldSpec =
    FieldSpec::new("http.response.line", "Status Line", FieldKind::Text);
/// Version announced by the server.
pub static RESPONSE_VERSION: FieldSpec =
    FieldSpec::new("http.response.version", "Version", FieldKind::Text);
/// Status code.
pub static STATUS_CODE: FieldSpec = FieldSpec::new("http.response.code", "Status Code", DEC);
/// Reason phrase.
pub static PHRASE: FieldSpec =
    FieldSpec::new("http.response.phrase", "Reason Phrase", FieldKind::Text);
/// One header line.
pub static HEADER: FieldSpec = FieldSpec::new("http.header", "Header", FieldKind::Text);
/// Header name.
pub static HEADER_NAME: FieldSpec = FieldSpec::new("http.header.name", "Name", FieldKind::Text);
/// Header value, without surrounding blanks.
pub static HEADER_VALUE: FieldSpec = FieldSpec::new("http.header.value", "Value", FieldKind::Text);
/// Host asked for.
pub static HOST: FieldSpec = FieldSpec::new("http.host", "Host", FieldKind::Text);
/// Client software.
pub static USER_AGENT: FieldSpec = FieldSpec::new("http.user_agent", "User Agent", FieldKind::Text);
/// Server software.
pub static SERVER: FieldSpec = FieldSpec::new("http.server", "Server", FieldKind::Text);
/// Media type of the body.
pub static CONTENT_TYPE: FieldSpec =
    FieldSpec::new("http.content_type", "Content Type", FieldKind::Text);
/// Length of the body, as announced.
pub static CONTENT_LENGTH: FieldSpec = FieldSpec::new("http.content_length", "Content Length", DEC);
/// Target of a redirection.
pub static LOCATION: FieldSpec = FieldSpec::new("http.location", "Location", FieldKind::Text);

/// Protocol description.
pub static HTTP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("http", "Hypertext Transfer Protocol", FieldKind::Protocol),
    short_name: "HTTP",
    fields: &[
        &REQUEST_LINE,
        &METHOD,
        &TARGET,
        &REQUEST_VERSION,
        &STATUS_LINE,
        &RESPONSE_VERSION,
        &STATUS_CODE,
        &PHRASE,
        &HEADER,
        &HEADER_NAME,
        &HEADER_VALUE,
        &HOST,
        &USER_AGENT,
        &SERVER,
        &CONTENT_TYPE,
        &CONTENT_LENGTH,
        &LOCATION,
    ],
};

const HEADER_FIELDS: HeaderFields = [&HEADER, &HEADER_NAME, &HEADER_VALUE];

/// Headers that also get a field of their own, for filters.
static KNOWN_HEADERS: [(&str, &FieldSpec); 6] = [
    ("host", &HOST),
    ("user-agent", &USER_AGENT),
    ("server", &SERVER),
    ("content-type", &CONTENT_TYPE),
    ("content-length", &CONTENT_LENGTH),
    ("location", &LOCATION),
];

/// HTTP/1.x dissector.
pub struct Http;

impl Dissector for Http {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&HTTP)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        starts_message(input.captured())
    }

    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        if !starts_message(input.captured()) {
            return Ok(Next::Opaque(OpaqueReason::Data, input));
        }
        let mut input = input.in_stream();
        if input.captured().starts_with(b"HTTP/") {
            let (line, range) = line(cx, &mut input, &STATUS_LINE)?;
            status_line(cx, line, range);
        } else {
            let (line, range) = line(cx, &mut input, &REQUEST_LINE)?;
            request_line(cx, line, range);
        }
        for _ in 0..MAX_HEADER_LINES {
            let (line, range) = line(cx, &mut input, &HEADER)?;
            if line.is_empty() {
                return Ok(if input.wire_len() == 0 {
                    Next::Done
                } else {
                    Next::Opaque(OpaqueReason::Data, input)
                });
            }
            header(cx, HEADER_FIELDS, &KNOWN_HEADERS, (line, range));
        }
        Err(cx.fail(DiagnosticKind::ResourceLimit, input.range()))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let text = |spec| match layer.get(spec) {
            Some(FieldValue::Str(text)) => Some(text),
            _ => None,
        };
        if let (Some(method), Some(target)) = (text(&METHOD), text(&TARGET)) {
            write!(out, "{method} ")?;
            return write_text(out, target);
        }
        if let Some(code) = unsigned(layer.get(&STATUS_CODE)) {
            write!(out, "{code}")?;
            if let Some(phrase) = text(&PHRASE).filter(|p| !p.is_empty()) {
                out.write_char(' ')?;
                write_text(out, phrase)?;
            }
            return Ok(());
        }
        // Start line longer than the segment.
        text(&REQUEST_LINE).or(text(&STATUS_LINE)).map_or(Ok(()), |line| write_text(out, line))
    }
}

/// A segment may start anywhere in the stream, so a message must be recognized by its
/// first bytes: a version, or a known method followed by a complete or unfinished
/// request line.
fn starts_message(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"HTTP/1.") {
        return true;
    }
    let method = METHODS
        .iter()
        .any(|m| bytes.strip_prefix(m.as_bytes()).is_some_and(|rest| rest.starts_with(b" ")));
    let line = bytes.iter().position(|b| *b == b'\n').and_then(|end| bytes.get(..end));
    method && line.is_none_or(|line| split_request(trim_cr(line)).is_some())
}

fn trim_cr(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r").unwrap_or(line)
}

/// Method, target and version of a request line.
pub(crate) fn split_request(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let (method, rest) = split_at_byte(line, line.iter().position(|b| *b == b' ')?)?;
    let (target, version) = split_at_byte(rest, rest.iter().rposition(|b| *b == b' ')?)?;
    version.starts_with(b"HTTP/1.").then_some((method, target, version))
}

/// What is before and after the byte at `index`.
fn split_at_byte(bytes: &[u8], index: usize) -> Option<(&[u8], &[u8])> {
    Some((bytes.get(..index)?, bytes.get(index + 1..)?))
}

/// Consumes one line. Returns it without its end, and the range of what is returned.
/// The caller emits it, except when its end is missing: the part present is then emitted.
pub(crate) fn line<'a>(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'a>,
    spec: &'static FieldSpec,
) -> Result<(&'a [u8], ByteRange), Stop> {
    let captured = input.captured();
    let Some(end) = captured.iter().position(|b| *b == b'\n') else {
        let (_, range) = cx.take(input, len32(captured.len()))?;
        if !range.is_empty() {
            cx.add(spec, StoredValue::Text(range), range);
        }
        // At least one byte is missing. Asking for it tells why.
        cx.take(input, 1)?;
        return Err(cx.fail(DiagnosticKind::MalformedField, range));
    };
    let (bytes, range) = cx.take(input, len32(end + 1))?;
    // A lone line feed is accepted, as RFC 9112, 2.2 allows.
    let content = trim_cr(bytes.strip_suffix(b"\n").unwrap_or(bytes));
    Ok((content, ByteRange::at(range.start(), len32(content.len()))))
}

/// Emits part of a line, `skip` bytes after its start.
pub(crate) fn part(
    cx: &mut DissectionContext<'_>,
    spec: &'static FieldSpec,
    line: ByteRange,
    skip: usize,
    bytes: &[u8],
) -> ByteRange {
    let range = ByteRange::at(line.start().saturating_add(len32(skip)), len32(bytes.len()));
    cx.add(spec, StoredValue::Text(range), range);
    range
}

fn request_line(cx: &mut DissectionContext<'_>, line: &[u8], range: ByteRange) {
    cx.group(&REQUEST_LINE, StoredValue::Text(range), range, |cx| {
        let Some((method, target, version)) = split_request(line) else {
            return cx.report(DiagnosticKind::MalformedField, range);
        };
        part(cx, &METHOD, range, 0, method);
        part(cx, &TARGET, range, method.len() + 1, target);
        part(cx, &REQUEST_VERSION, range, method.len() + target.len() + 2, version);
    });
}

fn status_line(cx: &mut DissectionContext<'_>, line: &[u8], range: ByteRange) {
    cx.group(&STATUS_LINE, StoredValue::Text(range), range, |cx| {
        let end = line.iter().position(|b| *b == b' ').unwrap_or(line.len());
        let version = line.get(..end).unwrap_or(line);
        part(cx, &RESPONSE_VERSION, range, 0, version);
        let rest = line.get(end + 1..).unwrap_or_default();
        let code_at = ByteRange::at(range.start().saturating_add(len32(end + 1)), 3);
        match rest {
            [a @ b'1'..=b'9', b @ b'0'..=b'9', c @ b'0'..=b'9', rest @ ..]
                if rest.is_empty() || rest.starts_with(b" ") =>
            {
                let digit = |d: &u8| u64::from(d - b'0');
                let code = digit(a) * 100 + digit(b) * 10 + digit(c);
                cx.add(&STATUS_CODE, StoredValue::Unsigned(code), code_at);
                if let Some(phrase) = rest.strip_prefix(b" ") {
                    part(cx, &PHRASE, range, end + 5, phrase);
                }
            }
            _ => cx.report(DiagnosticKind::MalformedField, range),
        }
    });
}

/// Fields of a header: the whole line, its name and its value.
pub(crate) type HeaderFields = [&'static FieldSpec; 3];

/// Emits a header line. The headers of `known` also get a field of their own.
pub(crate) fn header(
    cx: &mut DissectionContext<'_>,
    [whole, name_field, value_field]: HeaderFields,
    known: &[(&str, &'static FieldSpec)],
    (line, range): (&[u8], ByteRange),
) {
    cx.group(whole, StoredValue::Text(range), range, |cx| {
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            return cx.report(DiagnosticKind::Anomaly("folded HTTP header line"), range);
        }
        let split = line.iter().position(|b| *b == b':').and_then(|i| split_at_byte(line, i));
        let Some((name, value)) = split.filter(|(name, _)| !name.is_empty()) else {
            return cx.report(DiagnosticKind::MalformedField, range);
        };
        part(cx, name_field, range, 0, name);
        let blanks = value.iter().take_while(|b| matches!(b, b' ' | b'\t')).count();
        let value = value.trim_ascii();
        // An empty value stands right after the colon, blanks or not.
        let skip = name.len() + 1 + if value.is_empty() { 0 } else { blanks };
        let at = part(cx, value_field, range, skip, value);

        let known = known.iter().find(|(k, _)| name.eq_ignore_ascii_case(k.as_bytes()));
        match known {
            Some((_, spec)) if spec.kind == DEC => match decimal(value) {
                Some(number) => cx.add(spec, StoredValue::Unsigned(number), at),
                None => cx.report(DiagnosticKind::MalformedField, at),
            },
            Some((_, spec)) => cx.add(spec, StoredValue::Text(at), at),
            None => {}
        }
    });
}

/// Digits only: `parse` alone would accept a sign.
fn decimal(value: &[u8]) -> Option<u64> {
    let digits = value.iter().all(u8::is_ascii_digit);
    std::str::from_utf8(value).ok().filter(|_| digits)?.parse().ok()
}
