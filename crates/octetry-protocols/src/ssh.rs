//! SSH up to encryption: identification (RFC 4253 section 4.2), packets (section 6) and
//! negotiation of the algorithms (section 7.1).

use crate::{
    http::line,
    support::{opaque, raw, unsigned, within, write_text},
};
use octetry_core::{
    Base, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
/// Longest packet that every implementation must accept.
const MAX_PACKET: u32 = 35_000;
/// Packets read in one segment.
const MAX_PACKETS: usize = 32;
const NEGOTIATION: u8 = 20;
const NEW_KEYS: u8 = 21;

/// First line sent by each side.
pub static IDENTIFICATION: FieldSpec =
    FieldSpec::new("ssh.protocol", "Identification", FieldKind::Text);
/// One packet.
pub static PACKET: FieldSpec = FieldSpec::new("ssh.packet", "Packet", FieldKind::Group);
/// Length of the packet.
pub static PACKET_LEN: FieldSpec = FieldSpec::new("ssh.packet_length", "Packet Length", DEC);
/// Length of the padding.
pub static PADDING_LEN: FieldSpec = FieldSpec::new("ssh.padding_length", "Padding Length", DEC);
/// Message code.
pub static MESSAGE: FieldSpec =
    FieldSpec::new("ssh.message_code", "Message", DEC).with_names(message_name);
/// Content that is not decoded.
pub static PAYLOAD: FieldSpec = FieldSpec::new("ssh.payload", "Payload", FieldKind::Bytes);
/// Padding.
pub static PADDING: FieldSpec = FieldSpec::new("ssh.padding_string", "Padding", FieldKind::Bytes);
/// Random bytes of the negotiation.
pub static COOKIE: FieldSpec = FieldSpec::new("ssh.cookie", "Cookie", FieldKind::Bytes);
/// Key exchange methods.
pub static KEX: FieldSpec =
    FieldSpec::new("ssh.kex_algorithms", "Key Exchange Algorithms", FieldKind::Text);
/// Kinds of server key.
pub static HOST_KEY: FieldSpec =
    FieldSpec::new("ssh.server_host_key_algorithms", "Server Host Key Algorithms", FieldKind::Text);
/// Ciphers from client to server.
pub static CIPHER_UP: FieldSpec = FieldSpec::new(
    "ssh.encryption_algorithms_client_to_server",
    "Encryption, Client to Server",
    FieldKind::Text,
);
/// Ciphers from server to client.
pub static CIPHER_DOWN: FieldSpec = FieldSpec::new(
    "ssh.encryption_algorithms_server_to_client",
    "Encryption, Server to Client",
    FieldKind::Text,
);
/// Integrity checks from client to server.
pub static MAC_UP: FieldSpec = FieldSpec::new(
    "ssh.mac_algorithms_client_to_server",
    "Integrity, Client to Server",
    FieldKind::Text,
);
/// Integrity checks from server to client.
pub static MAC_DOWN: FieldSpec = FieldSpec::new(
    "ssh.mac_algorithms_server_to_client",
    "Integrity, Server to Client",
    FieldKind::Text,
);
/// Compression from client to server.
pub static COMPRESSION_UP: FieldSpec = FieldSpec::new(
    "ssh.compression_algorithms_client_to_server",
    "Compression, Client to Server",
    FieldKind::Text,
);
/// Compression from server to client.
pub static COMPRESSION_DOWN: FieldSpec = FieldSpec::new(
    "ssh.compression_algorithms_server_to_client",
    "Compression, Server to Client",
    FieldKind::Text,
);
/// Languages from client to server.
pub static LANGUAGE_UP: FieldSpec = FieldSpec::new(
    "ssh.languages_client_to_server",
    "Languages, Client to Server",
    FieldKind::Text,
);
/// Languages from server to client.
pub static LANGUAGE_DOWN: FieldSpec = FieldSpec::new(
    "ssh.languages_server_to_client",
    "Languages, Server to Client",
    FieldKind::Text,
);
/// A guessed key exchange packet follows.
pub static GUESS_FOLLOWS: FieldSpec =
    FieldSpec::new("ssh.first_kex_packet_follows", "Guessed Packet Follows", FieldKind::Bool);

/// Lists of the negotiation, in their order.
static LISTS: [&FieldSpec; 10] = [
    &KEX,
    &HOST_KEY,
    &CIPHER_UP,
    &CIPHER_DOWN,
    &MAC_UP,
    &MAC_DOWN,
    &COMPRESSION_UP,
    &COMPRESSION_DOWN,
    &LANGUAGE_UP,
    &LANGUAGE_DOWN,
];

/// Protocol description.
pub static SSH: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ssh", "Secure Shell", FieldKind::Protocol),
    short_name: "SSH",
    fields: &[
        &IDENTIFICATION,
        &PACKET,
        &PACKET_LEN,
        &PADDING_LEN,
        &MESSAGE,
        &PAYLOAD,
        &PADDING,
        &COOKIE,
        &KEX,
        &HOST_KEY,
        &CIPHER_UP,
        &CIPHER_DOWN,
        &MAC_UP,
        &MAC_DOWN,
        &COMPRESSION_UP,
        &COMPRESSION_DOWN,
        &LANGUAGE_UP,
        &LANGUAGE_DOWN,
        &GUESS_FOLLOWS,
    ],
};

fn message_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Disconnect",
        2 => "Ignore",
        3 => "Unimplemented",
        4 => "Debug",
        5 => "Service request",
        6 => "Service accept",
        20 => "Key exchange init",
        21 => "New keys",
        // The meaning of these depends on the method chosen.
        30..=49 => "Key exchange",
        _ => return None,
    })
}

/// SSH dissector.
pub struct Ssh;

impl Dissector for Ssh {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&SSH)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        input.captured().starts_with(b"SSH-") || is_clear_packet(input.captured())
    }

    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let mut input = input.in_stream();
        if input.captured().starts_with(b"SSH-") {
            let (_, range) = line(cx, &mut input, &IDENTIFICATION)?;
            cx.add(&IDENTIFICATION, StoredValue::Text(range), range);
        }
        for _ in 0..MAX_PACKETS {
            if input.wire_len() == 0 {
                return Ok(Next::Done);
            }
            if !is_clear_packet(input.captured()) {
                return Ok(Next::Opaque(OpaqueReason::Data, input));
            }
            let mut code = 0;
            cx.group_from(&PACKET, StoredValue::None, input.offset(), |cx| {
                packet(cx, &mut input, &mut code)
            })?;
            if code == NEW_KEYS && input.wire_len() > 0 {
                return Ok(Next::Opaque(OpaqueReason::Encrypted, input));
            }
        }
        Err(cx.fail(DiagnosticKind::ResourceLimit, input.range()))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let mut separator = "";
        if let Some(FieldValue::Str(text)) = layer.get(&IDENTIFICATION) {
            write_text(out, text)?;
            separator = ", ";
        }
        let fields = layer.root().into_iter().flat_map(|root| root.descendants());
        for code in fields.filter(|f| std::ptr::eq(f.spec(), &MESSAGE)) {
            if let Some(name) = unsigned(Some(code.value())).and_then(message_name) {
                write!(out, "{separator}{name}")?;
                separator = ", ";
            }
        }
        Ok(())
    }
}

/// Encrypted packets have the same shape but random content. The two high bytes of the
/// length, its multiple of eight and the code tell them apart.
fn is_clear_packet(bytes: &[u8]) -> bool {
    let [a, b, c, d, padding, code, ..] = *bytes else { return false };
    let len = u32::from_be_bytes([a, b, c, d]);
    (12..=MAX_PACKET).contains(&len)
        && (len + 4).is_multiple_of(8)
        && padding >= 4
        && u32::from(padding) + 2 <= len
        && message_name(code.into()).is_some()
}

fn packet(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    code: &mut u8,
) -> Result<(), Stop> {
    let len = cx.u32(input, &PACKET_LEN)?;
    within(cx, input, len, |cx, input| {
        let padding = u32::from(cx.u8(input, &PADDING_LEN)?);
        let content = len.saturating_sub(padding + 1);
        within(cx, input, content, |cx, input| {
            *code = cx.u8(input, &MESSAGE)?;
            if *code == NEGOTIATION {
                negotiation(cx, input)
            } else {
                opaque(cx, input, &PAYLOAD, content.saturating_sub(1))
            }
        })?;
        opaque(cx, input, &PADDING, padding)
    })
}

fn negotiation(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    raw(cx, input, &COOKIE, 16, StoredValue::Bytes)?;
    for list in LISTS {
        let (len, _) = cx.array(input, list)?;
        raw(cx, input, list, u32::from_be_bytes(len), StoredValue::Text)?;
    }
    let ([follows], range) = cx.array(input, &GUESS_FOLLOWS)?;
    cx.add(&GUESS_FOLLOWS, StoredValue::Bool(follows != 0), range);
    // Reserved.
    cx.take(input, 4)?;
    Ok(())
}
