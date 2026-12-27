//! MQTT 3.1.1 and 5.0 (OASIS standards, sections 2 and 3).

use crate::support::{opaque, raw, unsigned, write_text};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const MAX_MESSAGES: usize = 64;
const CONNECT: u8 = 1;
const CONNACK: u8 = 2;
const PUBLISH: u8 = 3;
const SUBSCRIBE: u8 = 8;
const UNSUBSCRIBE: u8 = 10;
const AUTH: u8 = 15;

/// One message.
pub static MESSAGE: FieldSpec = FieldSpec::new("mqtt.message", "Message", FieldKind::Group);
/// Message type.
pub static TYPE: FieldSpec = FieldSpec::new("mqtt.msgtype", "Type", DEC).with_names(type_name);
/// Delivery guarantee.
pub static QOS: FieldSpec =
    FieldSpec::new("mqtt.qos", "Quality of Service", DEC).with_names(qos_name);
/// The server keeps the message for later subscribers.
pub static RETAIN: FieldSpec = FieldSpec::new("mqtt.retain", "Retain", FieldKind::Bool);
/// Length after the first two to five bytes.
pub static LENGTH: FieldSpec = FieldSpec::new("mqtt.len", "Remaining Length", DEC);
/// Name of the protocol.
pub static PROTOCOL_NAME: FieldSpec =
    FieldSpec::new("mqtt.protoname", "Protocol Name", FieldKind::Text);
/// Version.
pub static VERSION: FieldSpec = FieldSpec::new("mqtt.ver", "Version", DEC).with_names(version_name);
/// A user name follows.
pub static HAS_USER: FieldSpec =
    FieldSpec::new("mqtt.conflag.uname", "User Name Present", FieldKind::Bool);
/// A password follows.
pub static HAS_PASSWORD: FieldSpec =
    FieldSpec::new("mqtt.conflag.passwd", "Password Present", FieldKind::Bool);
/// Longest silence accepted, in seconds.
pub static KEEP_ALIVE: FieldSpec = FieldSpec::new("mqtt.kalive", "Keep Alive (seconds)", DEC);
/// Name of the device.
pub static CLIENT: FieldSpec = FieldSpec::new("mqtt.clientid", "Client ID", FieldKind::Text);
/// Answer to a connection.
pub static RESULT: FieldSpec =
    FieldSpec::new("mqtt.conack.val", "Result", DEC).with_names(result_name);
/// Topic.
pub static TOPIC: FieldSpec = FieldSpec::new("mqtt.topic", "Topic", FieldKind::Text);
/// Number of the message.
pub static PACKET_ID: FieldSpec = FieldSpec::new("mqtt.msgid", "Message Identifier", DEC);
/// Content that is not decoded.
pub static CONTENT: FieldSpec = FieldSpec::new("mqtt.msg", "Content", FieldKind::Bytes);

/// Protocol description.
pub static MQTT: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("mqtt", "MQTT", FieldKind::Protocol),
    short_name: "MQTT",
    fields: &[
        &MESSAGE,
        &TYPE,
        &QOS,
        &RETAIN,
        &LENGTH,
        &PROTOCOL_NAME,
        &VERSION,
        &HAS_USER,
        &HAS_PASSWORD,
        &KEEP_ALIVE,
        &CLIENT,
        &RESULT,
        &TOPIC,
        &PACKET_ID,
        &CONTENT,
    ],
};

fn type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Connect",
        2 => "Connect answer",
        3 => "Publish",
        4 => "Publish acknowledgment",
        5 => "Publish received",
        6 => "Publish release",
        7 => "Publish complete",
        8 => "Subscribe",
        9 => "Subscribe answer",
        10 => "Unsubscribe",
        11 => "Unsubscribe answer",
        12 => "Ping",
        13 => "Ping answer",
        14 => "Disconnect",
        15 => "Authentication",
        _ => return None,
    })
}

fn qos_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "At most once",
        1 => "At least once",
        2 => "Exactly once",
        _ => return None,
    })
}

fn version_name(value: u64) -> Option<&'static str> {
    Some(match value {
        3 => "3.1",
        4 => "3.1.1",
        5 => "5.0",
        _ => return None,
    })
}

fn result_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Accepted",
        1 => "Unacceptable version",
        2 | 0x85 => "Client ID rejected",
        3 | 0x88 => "Server unavailable",
        4 | 0x86 => "Bad user name or password",
        5 | 0x87 => "Not authorized",
        _ => return None,
    })
}

/// MQTT dissector.
pub struct Mqtt;

impl Dissector for Mqtt {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&MQTT)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        starts_message(input.captured())
    }

    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let mut input = input.in_stream();
        for _ in 0..MAX_MESSAGES {
            if input.wire_len() == 0 {
                return Ok(Next::Done);
            }
            if !starts_message(input.captured()) {
                return Ok(Next::Opaque(OpaqueReason::Data, input));
            }
            cx.group_from(&MESSAGE, StoredValue::None, input.offset(), |cx| {
                message(cx, &mut input)
            })?;
        }
        Err(cx.fail(DiagnosticKind::ResourceLimit, input.range()))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(message) = layer.root().and_then(|root| root.children().next()) else {
            return Ok(());
        };
        let find = |spec| crate::support::first(message, spec);
        if let Some(name) = unsigned(find(&TYPE)).and_then(type_name) {
            out.write_str(name)?;
        }
        match find(&TOPIC).or_else(|| find(&CLIENT)) {
            Some(FieldValue::Str(text)) if !text.is_empty() => {
                out.write_char(' ')?;
                write_text(out, text)
            }
            _ => Ok(()),
        }
    }
}

/// Up to four bytes of seven bits, the lowest first. Returns the value and its size.
fn remaining_length(bytes: &[u8]) -> Option<(u32, u32)> {
    let mut value = 0;
    for (byte, index) in bytes.iter().zip(0..4u32) {
        value |= u32::from(byte & 0x7F) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, index + 1));
        }
    }
    None
}

/// A segment may start in the middle of a message. The flags that the standard imposes,
/// and the sizes, tell most of these cases apart.
fn starts_message(bytes: &[u8]) -> bool {
    let Some((first, rest)) = bytes.split_first() else { return false };
    let Some((len, size)) = remaining_length(rest) else { return false };
    let body = usize::try_from(size).ok().and_then(|size| rest.get(size..)).unwrap_or_default();
    let (kind, flags) = (first >> 4, first & 0xF);
    match kind {
        CONNECT => {
            flags == 0 && (body.starts_with(b"\0\x04MQTT") || body.starts_with(b"\0\x06MQIsdp"))
        }
        PUBLISH => {
            let [high, low, topic @ ..] = body else { return false };
            let topic_len = u16::from_be_bytes([*high, *low]);
            let topic = topic.get(..topic_len.into()).unwrap_or(topic);
            flags >> 1 & 3 != 3
                && u32::from(topic_len) + 2 <= len
                && topic.iter().all(|b| *b >= 0x20 && *b != 0x7F)
        }
        // Without properties, which are rare, these have a fixed size.
        CONNACK => flags == 0 && len >= 2 && body.first().is_none_or(|b| *b <= 1),
        4 | 5 | 7 | 9 | 11 => flags == 0 && len >= 2,
        6 | SUBSCRIBE | UNSUBSCRIBE => flags == 2 && len >= 2,
        12 | 13 => flags == 0 && len == 0,
        14 | AUTH => flags == 0,
        _ => false,
    }
}

fn message(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    let ([first], range) = cx.array(input, &TYPE)?;
    let kind = first >> 4;
    cx.add(&TYPE, StoredValue::Unsigned(kind.into()), range);
    let qos = first >> 1 & 3;
    if kind == PUBLISH {
        cx.add(&QOS, StoredValue::Unsigned(qos.into()), range);
        cx.add(&RETAIN, StoredValue::Bool(first & 1 != 0), range);
    }
    // `starts_message` checked that it is whole.
    let (len, size) = remaining_length(input.captured()).unwrap_or_default();
    let (_, range) = cx.take(input, size)?;
    cx.add(&LENGTH, StoredValue::Unsigned(len.into()), range);
    let mut body = input.truncate(len);
    match kind {
        CONNECT => connect(cx, &mut body)?,
        CONNACK => {
            cx.take(&mut body, 1)?;
            cx.u8(&mut body, &RESULT)?;
        }
        PUBLISH => {
            text(cx, &mut body, &TOPIC)?;
            if qos > 0 {
                cx.u16(&mut body, &PACKET_ID)?;
            }
        }
        4..=11 => {
            cx.u16(&mut body, &PACKET_ID)?;
            // The version, which is only in the first message of the connection, says
            // whether properties come first. A topic starts with a zero in practice.
            let is_list = matches!(kind, SUBSCRIBE | UNSUBSCRIBE);
            while is_list && matches!(body.captured(), [0, 1..=255, ..]) {
                text(cx, &mut body, &TOPIC)?;
                if kind == SUBSCRIBE {
                    let ([options], range) = cx.array(&mut body, &QOS)?;
                    cx.add(&QOS, StoredValue::Unsigned((options & 3).into()), range);
                }
            }
        }
        _ => {}
    }
    let rest = body.wire_len();
    opaque(cx, &mut body, &CONTENT, rest)?;
    cx.take(input, len)?;
    Ok(())
}

fn connect(cx: &mut DissectionContext<'_>, body: &mut Input<'_>) -> Result<(), Stop> {
    text(cx, body, &PROTOCOL_NAME)?;
    let version = cx.u8(body, &VERSION)?;
    let ([flags], range) = cx.array(body, &HAS_USER)?;
    cx.add(&HAS_USER, StoredValue::Bool(flags & 0x80 != 0), range);
    cx.add(&HAS_PASSWORD, StoredValue::Bool(flags & 0x40 != 0), range);
    cx.u16(body, &KEEP_ALIVE)?;
    if version == 5 {
        let Some((len, size)) = remaining_length(body.captured()) else {
            let range = ByteRange::at(body.offset(), 0);
            return Err(cx.fail(DiagnosticKind::MalformedField, range));
        };
        cx.take(body, size)?;
        opaque(cx, body, &CONTENT, len)?;
    }
    text(cx, body, &CLIENT)
}

/// Text preceded by its length on two bytes.
fn text(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    field: &'static FieldSpec,
) -> Result<(), Stop> {
    let (len, _) = cx.array(input, field)?;
    raw(cx, input, field, u16::from_be_bytes(len).into(), StoredValue::Text)?;
    Ok(())
}
