//! SSDP (UPnP Device Architecture 2.0, section 1): discovery of devices with HTTP
//! messages in UDP datagrams.

use crate::{
    http::{HeaderFields, header, line, part, split_request},
    support::{unsigned, write_text},
};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
/// Lines read after the start line, the empty one included.
const MAX_HEADER_LINES: usize = 64;
/// Start line of an answer.
const ANSWER: &[u8] = b"HTTP/1.1 200";

/// First line.
pub static START_LINE: FieldSpec = FieldSpec::new("ssdp.start_line", "Start Line", FieldKind::Text);
/// Method of a request.
pub static METHOD: FieldSpec = FieldSpec::new("ssdp.method", "Method", FieldKind::Text);
/// Status code of an answer.
pub static STATUS_CODE: FieldSpec = FieldSpec::new("ssdp.response.code", "Status Code", DEC);
/// One header line.
pub static HEADER: FieldSpec = FieldSpec::new("ssdp.header", "Header", FieldKind::Text);
/// Header name.
pub static HEADER_NAME: FieldSpec = FieldSpec::new("ssdp.header.name", "Name", FieldKind::Text);
/// Header value.
pub static HEADER_VALUE: FieldSpec = FieldSpec::new("ssdp.header.value", "Value", FieldKind::Text);
/// What is searched.
pub static SEARCH_TARGET: FieldSpec = FieldSpec::new("ssdp.st", "Search Target", FieldKind::Text);
/// What is announced.
pub static NOTIFICATION_TYPE: FieldSpec =
    FieldSpec::new("ssdp.nt", "Notification Type", FieldKind::Text);
/// Arrival, departure or update.
pub static NOTIFICATION_SUBTYPE: FieldSpec =
    FieldSpec::new("ssdp.nts", "Notification Subtype", FieldKind::Text);
/// Unique name of the service.
pub static SERVICE_NAME: FieldSpec =
    FieldSpec::new("ssdp.usn", "Unique Service Name", FieldKind::Text);
/// Address of the description of the device.
pub static LOCATION: FieldSpec = FieldSpec::new("ssdp.location", "Location", FieldKind::Text);
/// Software of the device.
pub static SERVER: FieldSpec = FieldSpec::new("ssdp.server", "Server", FieldKind::Text);
/// Longest time before an answer.
pub static MAX_WAIT: FieldSpec = FieldSpec::new("ssdp.mx", "Maximum Wait (seconds)", DEC);

/// Protocol description.
pub static SSDP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ssdp", "Simple Service Discovery Protocol", FieldKind::Protocol),
    short_name: "SSDP",
    fields: &[
        &START_LINE,
        &METHOD,
        &STATUS_CODE,
        &HEADER,
        &HEADER_NAME,
        &HEADER_VALUE,
        &SEARCH_TARGET,
        &NOTIFICATION_TYPE,
        &NOTIFICATION_SUBTYPE,
        &SERVICE_NAME,
        &LOCATION,
        &SERVER,
        &MAX_WAIT,
    ],
};

const HEADER_FIELDS: HeaderFields = [&HEADER, &HEADER_NAME, &HEADER_VALUE];

static KNOWN_HEADERS: [(&str, &FieldSpec); 7] = [
    ("st", &SEARCH_TARGET),
    ("nt", &NOTIFICATION_TYPE),
    ("nts", &NOTIFICATION_SUBTYPE),
    ("usn", &SERVICE_NAME),
    ("location", &LOCATION),
    ("server", &SERVER),
    ("mx", &MAX_WAIT),
];

/// SSDP dissector.
pub struct Ssdp;

impl Dissector for Ssdp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&SSDP)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        starts_message(input.captured())
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        if !starts_message(input.captured()) {
            return Ok(Next::Opaque(OpaqueReason::Data, input));
        }
        let (start, range) = line(cx, &mut input, &START_LINE)?;
        cx.group(&START_LINE, StoredValue::Text(range), range, |cx| {
            if start.starts_with(ANSWER) {
                let at = ByteRange::at(range.start().saturating_add(9), 3);
                cx.add(&STATUS_CODE, StoredValue::Unsigned(200), at);
            } else if let Some((method, ..)) = split_request(start) {
                part(cx, &METHOD, range, 0, method);
            } else {
                cx.report(DiagnosticKind::MalformedField, range);
            }
        });
        for _ in 0..MAX_HEADER_LINES {
            // Some devices leave out the empty line.
            if input.wire_len() == 0 {
                return Ok(Next::Done);
            }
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
        match (text(&METHOD), unsigned(layer.get(&STATUS_CODE))) {
            (Some(method), _) => write_text(out, method)?,
            (None, Some(_)) => out.write_str("Answer")?,
            _ => return Ok(()),
        }
        let details = [&NOTIFICATION_SUBTYPE, &NOTIFICATION_TYPE, &SEARCH_TARGET];
        for value in details.into_iter().filter_map(text) {
            out.write_char(' ')?;
            write_text(out, value)?;
        }
        Ok(())
    }
}

fn starts_message(bytes: &[u8]) -> bool {
    [&b"M-SEARCH "[..], b"NOTIFY ", ANSWER].iter().any(|start| bytes.starts_with(start))
}
