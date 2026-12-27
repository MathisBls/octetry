//! SIP (RFC 3261 section 7): messages that set up calls.

use crate::{
    http::{HeaderFields, header, line, part},
    support::{unsigned, write_text},
};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const MAX_HEADER_LINES: usize = 128;
const VERSION: &[u8] = b"SIP/2.0";
/// Methods of RFC 3261 and of its extensions.
const METHODS: [&str; 14] = [
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "REGISTER",
    "OPTIONS",
    "PRACK",
    "SUBSCRIBE",
    "NOTIFY",
    "PUBLISH",
    "INFO",
    "REFER",
    "MESSAGE",
    "UPDATE",
];

/// First line.
pub static START_LINE: FieldSpec = FieldSpec::new("sip.start_line", "Start Line", FieldKind::Text);
/// Method of a request.
pub static METHOD: FieldSpec = FieldSpec::new("sip.method", "Method", FieldKind::Text);
/// Address called.
pub static TARGET: FieldSpec = FieldSpec::new("sip.r_uri", "Request URI", FieldKind::Text);
/// Code of an answer.
pub static STATUS_CODE: FieldSpec =
    FieldSpec::new("sip.status_code", "Status Code", FieldKind::Unsigned(Base::Dec));
/// Text of an answer.
pub static PHRASE: FieldSpec = FieldSpec::new("sip.reason", "Reason Phrase", FieldKind::Text);
/// Header line.
pub static HEADER: FieldSpec = FieldSpec::new("sip.header", "Header", FieldKind::Text);
/// Header name.
pub static HEADER_NAME: FieldSpec = FieldSpec::new("sip.header.name", "Name", FieldKind::Text);
/// Header value.
pub static HEADER_VALUE: FieldSpec = FieldSpec::new("sip.header.value", "Value", FieldKind::Text);
/// Caller.
pub static FROM: FieldSpec = FieldSpec::new("sip.from", "From", FieldKind::Text);
/// Person called.
pub static TO: FieldSpec = FieldSpec::new("sip.to", "To", FieldKind::Text);
/// Identifier of the call.
pub static CALL_ID: FieldSpec = FieldSpec::new("sip.call_id", "Call ID", FieldKind::Text);
/// Number of the request and its method.
pub static CSEQ: FieldSpec = FieldSpec::new("sip.cseq", "Request Number", FieldKind::Text);
/// Program or device.
pub static USER_AGENT: FieldSpec = FieldSpec::new("sip.user_agent", "User Agent", FieldKind::Text);
/// Format of the body.
pub static CONTENT_TYPE: FieldSpec =
    FieldSpec::new("sip.content_type", "Content Type", FieldKind::Text);

/// Protocol description.
pub static SIP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("sip", "Session Initiation Protocol", FieldKind::Protocol),
    short_name: "SIP",
    fields: &[
        &START_LINE,
        &METHOD,
        &TARGET,
        &STATUS_CODE,
        &PHRASE,
        &HEADER,
        &HEADER_NAME,
        &HEADER_VALUE,
        &FROM,
        &TO,
        &CALL_ID,
        &CSEQ,
        &USER_AGENT,
        &CONTENT_TYPE,
    ],
};

const HEADER_FIELDS: HeaderFields = [&HEADER, &HEADER_NAME, &HEADER_VALUE];

/// Headers that also get a field of their own, with their short forms.
static KNOWN_HEADERS: [(&str, &FieldSpec); 10] = [
    ("from", &FROM),
    ("f", &FROM),
    ("to", &TO),
    ("t", &TO),
    ("call-id", &CALL_ID),
    ("i", &CALL_ID),
    ("cseq", &CSEQ),
    ("user-agent", &USER_AGENT),
    ("content-type", &CONTENT_TYPE),
    ("c", &CONTENT_TYPE),
];

/// SIP dissector, over UDP or TCP.
pub struct Sip {
    /// The message may continue in the next segment.
    pub in_stream: bool,
}

impl Dissector for Sip {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&SIP)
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
        let mut input = if self.in_stream { input.in_stream() } else { input };
        let (start, range) = line(cx, &mut input, &START_LINE)?;
        cx.group(&START_LINE, StoredValue::Text(range), range, |cx| start_line(cx, start, range));
        for _ in 0..MAX_HEADER_LINES {
            let (text, range) = line(cx, &mut input, &HEADER)?;
            if text.is_empty() {
                return Ok(if input.wire_len() == 0 {
                    Next::Done
                } else {
                    Next::Opaque(OpaqueReason::Data, input)
                });
            }
            header(cx, HEADER_FIELDS, &KNOWN_HEADERS, (text, range));
        }
        Err(cx.fail(DiagnosticKind::ResourceLimit, input.range()))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let text = |spec| match layer.get(spec) {
            Some(FieldValue::Str(text)) => Some(text),
            _ => None,
        };
        let detail = if let Some(method) = text(&METHOD) {
            write_text(out, method)?;
            text(&TARGET)
        } else if let Some(code) = unsigned(layer.get(&STATUS_CODE)) {
            write!(out, "{code}")?;
            text(&PHRASE)
        } else {
            None
        };
        match detail.filter(|text| !text.is_empty()) {
            Some(detail) => {
                out.write_char(' ')?;
                write_text(out, detail)
            }
            None => Ok(()),
        }
    }
}

fn starts_message(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"SIP/2.0 ") {
        return true;
    }
    let method = METHODS
        .iter()
        .any(|m| bytes.strip_prefix(m.as_bytes()).is_some_and(|rest| rest.starts_with(b" ")));
    let line = bytes.iter().position(|b| *b == b'\n').and_then(|end| bytes.get(..end));
    method && line.is_none_or(|line| split_request(line.trim_ascii_end()).is_some())
}

/// Method and target of a request line.
fn split_request(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let line = line.strip_suffix(VERSION)?.strip_suffix(b" ")?;
    let (method, target) = line.split_at_checked(line.iter().position(|b| *b == b' ')?)?;
    Some((method, target.get(1..)?))
}

fn start_line(cx: &mut DissectionContext<'_>, line: &[u8], range: ByteRange) {
    if let Some((method, target)) = split_request(line) {
        part(cx, &METHOD, range, 0, method);
        part(cx, &TARGET, range, method.len() + 1, target);
        return;
    }
    let after = line.strip_prefix(VERSION).and_then(|rest| rest.strip_prefix(b" "));
    match after {
        Some([a @ b'1'..=b'6', b @ b'0'..=b'9', c @ b'0'..=b'9', rest @ ..])
            if rest.is_empty() || rest.starts_with(b" ") =>
        {
            let digit = |d: &u8| u64::from(d - b'0');
            let code = digit(a) * 100 + digit(b) * 10 + digit(c);
            let at = ByteRange::at(range.start().saturating_add(8), 3);
            cx.add(&STATUS_CODE, StoredValue::Unsigned(code), at);
            if let Some(phrase) = rest.strip_prefix(b" ") {
                part(cx, &PHRASE, range, 12, phrase);
            }
        }
        _ => cx.report(DiagnosticKind::MalformedField, range),
    }
}
