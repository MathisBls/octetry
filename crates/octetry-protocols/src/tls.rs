//! TLS records and hello messages (RFC 5246, 6066, 7301, 8446, 8701).
//!
//! Nothing is decrypted: protected records are shown as such.

use crate::support::{children, first, opaque, raw, u24, unsigned, within, write_name, write_text};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldRef, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);

const CHANGE_CIPHER_SPEC: u8 = 20;
const ALERT: u8 = 21;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;
const HEARTBEAT: u8 = 24;

const HELLO_REQUEST: u8 = 0;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;

const SERVER_NAME: u16 = 0;
const SUPPORTED_GROUPS: u16 = 10;
const ALPN: u16 = 16;
const SUPPORTED_VERSIONS: u16 = 43;
const KEY_SHARE: u16 = 51;

/// Largest record: 2^14 bytes, plus the expansion TLS 1.2 allows.
const MAX_RECORD: u16 = 16_384 + 2_048;
/// Handshake messages announced longer than this are taken for encrypted bytes.
const MAX_PLAUSIBLE_HANDSHAKE: u32 = 1 << 17;
/// Records and messages named in the summary.
const MAX_SUMMARY_ITEMS: usize = 5;

/// `random` of a ServerHello that is a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// One record.
pub static RECORD: FieldSpec = FieldSpec::new("tls.record", "Record", FieldKind::Group);
/// Content type.
pub static CONTENT_TYPE: FieldSpec =
    FieldSpec::new("tls.record.content_type", "Content Type", DEC).with_names(content_name);
/// Version in the record header, frozen for compatibility.
pub static RECORD_VERSION: FieldSpec =
    FieldSpec::new("tls.record.version", "Record Version", HEX).with_names(version_name);
/// Record length.
pub static RECORD_LENGTH: FieldSpec = FieldSpec::new("tls.record.length", "Length", DEC);
/// Encrypted content of an application data record.
pub static APP_DATA: FieldSpec = FieldSpec::new("tls.app_data", "Encrypted Data", FieldKind::Bytes);
/// Content of a change cipher spec record.
pub static CHANGE_CIPHER: FieldSpec =
    FieldSpec::new("tls.change_cipher_spec", "Change Cipher Spec", DEC);
/// Alert level.
pub static ALERT_LEVEL: FieldSpec =
    FieldSpec::new("tls.alert_message.level", "Level", DEC).with_names(level_name);
/// Alert description.
pub static ALERT_DESCRIPTION: FieldSpec =
    FieldSpec::new("tls.alert_message.desc", "Description", DEC).with_names(alert_name);
/// Encrypted alert.
pub static ENCRYPTED_ALERT: FieldSpec =
    FieldSpec::new("tls.alert_message.encrypted", "Encrypted Alert", FieldKind::Bytes);
/// Heartbeat content.
pub static HEARTBEAT_DATA: FieldSpec =
    FieldSpec::new("tls.heartbeat_message", "Heartbeat", FieldKind::Bytes);
/// One handshake message.
pub static MESSAGE: FieldSpec =
    FieldSpec::new("tls.handshake", "Handshake Message", FieldKind::Group);
/// Handshake type.
pub static MESSAGE_TYPE: FieldSpec =
    FieldSpec::new("tls.handshake.type", "Type", DEC).with_names(handshake_name);
/// Handshake length.
pub static MESSAGE_LENGTH: FieldSpec = FieldSpec::new("tls.handshake.length", "Length", DEC);
/// Handshake message that is not decoded.
pub static MESSAGE_DATA: FieldSpec = FieldSpec::new("tls.handshake.data", "Data", FieldKind::Bytes);
/// Handshake record that does not start with a readable message.
pub static HANDSHAKE_OPAQUE: FieldSpec = FieldSpec::new(
    "tls.handshake.opaque",
    "Encrypted or Continued Handshake Data",
    FieldKind::Bytes,
);
/// Version in a hello message; TLS 1.3 announces itself in an extension.
pub static HELLO_VERSION: FieldSpec =
    FieldSpec::new("tls.handshake.version", "Legacy Version", HEX).with_names(version_name);
/// Random.
pub static RANDOM: FieldSpec = FieldSpec::new("tls.handshake.random", "Random", FieldKind::Bytes);
/// Session identifier length.
pub static SESSION_ID_LENGTH: FieldSpec =
    FieldSpec::new("tls.handshake.session_id_length", "Session ID Length", DEC);
/// Session identifier.
pub static SESSION_ID: FieldSpec =
    FieldSpec::new("tls.handshake.session_id", "Session ID", FieldKind::Bytes);
/// Length of the cipher suite list.
pub static CIPHER_SUITES_LENGTH: FieldSpec =
    FieldSpec::new("tls.handshake.cipher_suites_length", "Cipher Suites Length", DEC);
/// Cipher suite, offered or chosen.
pub static CIPHER_SUITE: FieldSpec =
    FieldSpec::new("tls.handshake.ciphersuite", "Cipher Suite", HEX).with_names(cipher_name);
/// Length of the compression method list.
pub static COMPRESSIONS_LENGTH: FieldSpec =
    FieldSpec::new("tls.handshake.comp_methods_length", "Compression Methods Length", DEC);
/// Compression method, offered or chosen.
pub static COMPRESSION: FieldSpec =
    FieldSpec::new("tls.handshake.comp_method", "Compression Method", DEC);
/// Length of all extensions.
pub static EXTENSIONS_LENGTH: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_length", "Extensions Length", DEC);
/// One extension.
pub static EXTENSION: FieldSpec =
    FieldSpec::new("tls.handshake.extension", "Extension", FieldKind::Group);
/// Extension type.
pub static EXTENSION_TYPE: FieldSpec =
    FieldSpec::new("tls.handshake.extension.type", "Type", DEC).with_names(extension_name);
/// Extension length.
pub static EXTENSION_LENGTH: FieldSpec =
    FieldSpec::new("tls.handshake.extension.len", "Length", DEC);
/// Extension data that is not decoded.
pub static EXTENSION_DATA: FieldSpec =
    FieldSpec::new("tls.handshake.extension.data", "Data", FieldKind::Bytes);
/// Length of a list inside an extension.
pub static LIST_LENGTH: FieldSpec =
    FieldSpec::new("tls.handshake.extension.list_length", "List Length", DEC);
/// Kind of server name; 0 is a host name.
pub static NAME_TYPE: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_server_name_type", "Name Type", DEC);
/// Length of the server name.
pub static NAME_LENGTH: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_server_name_len", "Name Length", DEC);
/// Server name asked for (SNI).
pub static SNI: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_server_name", "Server Name", FieldKind::Text);
/// Application protocol, offered or chosen.
pub static ALPN_PROTOCOL: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_alpn_str", "ALPN Protocol", FieldKind::Text);
/// Version, offered or chosen.
pub static SUPPORTED_VERSION: FieldSpec =
    FieldSpec::new("tls.handshake.extensions.supported_version", "Supported Version", HEX)
        .with_names(version_name);
/// Key exchange group supported by the client.
pub static SUPPORTED_GROUP: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_supported_group", "Supported Group", HEX)
        .with_names(group_name);
/// One key share.
pub static KEY_SHARE_ENTRY: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_key_share", "Key Share", FieldKind::Group);
/// Group of a key share.
pub static KEY_SHARE_GROUP: FieldSpec =
    FieldSpec::new("tls.handshake.extensions_key_share_group", "Group", HEX).with_names(group_name);
/// Length of a public key.
pub static KEY_LENGTH: FieldSpec = FieldSpec::new(
    "tls.handshake.extensions_key_share_key_exchange_length",
    "Key Exchange Length",
    DEC,
);
/// Public key.
pub static KEY: FieldSpec = FieldSpec::new(
    "tls.handshake.extensions_key_share_key_exchange",
    "Key Exchange",
    FieldKind::Bytes,
);

/// Protocol description.
pub static TLS: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("tls", "Transport Layer Security", FieldKind::Protocol),
    short_name: "TLS",
    fields: &[
        &RECORD,
        &CONTENT_TYPE,
        &RECORD_VERSION,
        &RECORD_LENGTH,
        &APP_DATA,
        &CHANGE_CIPHER,
        &ALERT_LEVEL,
        &ALERT_DESCRIPTION,
        &ENCRYPTED_ALERT,
        &HEARTBEAT_DATA,
        &MESSAGE,
        &MESSAGE_TYPE,
        &MESSAGE_LENGTH,
        &MESSAGE_DATA,
        &HANDSHAKE_OPAQUE,
        &HELLO_VERSION,
        &RANDOM,
        &SESSION_ID_LENGTH,
        &SESSION_ID,
        &CIPHER_SUITES_LENGTH,
        &CIPHER_SUITE,
        &COMPRESSIONS_LENGTH,
        &COMPRESSION,
        &EXTENSIONS_LENGTH,
        &EXTENSION,
        &EXTENSION_TYPE,
        &EXTENSION_LENGTH,
        &EXTENSION_DATA,
        &LIST_LENGTH,
        &NAME_TYPE,
        &NAME_LENGTH,
        &SNI,
        &ALPN_PROTOCOL,
        &SUPPORTED_VERSION,
        &SUPPORTED_GROUP,
        &KEY_SHARE_ENTRY,
        &KEY_SHARE_GROUP,
        &KEY_LENGTH,
        &KEY,
    ],
};

/// TLS dissector.
pub struct Tls;

impl Dissector for Tls {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&TLS)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        let bytes = input.captured();
        let length = match bytes {
            [_, _, _, high, low, ..] => u16::from_be_bytes([*high, *low]),
            _ => 0,
        };
        bytes.len() >= 3 && starts_record(bytes) && length <= MAX_RECORD
    }

    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let mut input = input.in_stream();
        let mut encrypted = false;
        // Each turn consumes a record header.
        while starts_record(input.captured()) {
            cx.group_from(&RECORD, StoredValue::None, input.offset(), |cx| {
                record(cx, &mut input, &mut encrypted)
            })?;
        }
        if input.wire_len() == 0 {
            return Ok(Next::Done);
        }
        // A segment that starts within a record, or something else than TLS.
        Ok(Next::Opaque(OpaqueReason::Data, input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let mut summary = Summary { out, count: 0, last: None };
        for record in children(layer, &RECORD) {
            summary.record(record)?;
        }
        Ok(())
    }
}

/// Server name asked for by the ClientHello at the start of `stream`: contiguous bytes
/// from the client, starting with a TLS record.
///
/// `None` if there is no ClientHello or no server name, or if the bytes stop before it.
/// Only the first record is read. The name is not empty and holds visible ASCII only.
pub fn client_hello_sni(stream: &[u8]) -> Option<&str> {
    let mut stream = Bytes(stream);
    let [HANDSHAKE, 3, _] = stream.array()? else { return None };
    let len = stream.u16()?;
    // Bytes that are missing at the end do not matter if the name comes before.
    let mut record = stream.up_to(len.into());
    let [CLIENT_HELLO, a, b, c] = record.array()? else { return None };
    let len = usize::try_from(u32::from_be_bytes([0, a, b, c])).ok()?;
    let mut hello = record.up_to(len);
    hello.take(2 + 32)?;
    let [len] = hello.array()?;
    hello.take(len.into())?;
    let len = hello.u16()?;
    hello.take(len.into())?;
    let [len] = hello.array()?;
    hello.take(len.into())?;
    let len = hello.u16()?;
    let mut extensions = hello.up_to(len.into());
    loop {
        let (kind, len) = (extensions.u16()?, extensions.u16()?);
        if kind != SERVER_NAME {
            extensions.take(len.into())?;
            continue;
        }
        let mut names = extensions.up_to(len.into());
        let len = names.u16()?;
        let mut names = names.up_to(len.into());
        loop {
            let [kind] = names.array()?;
            let len = names.u16()?;
            let name = names.take(len.into())?;
            if kind == 0 {
                let visible = !name.is_empty() && name.iter().all(u8::is_ascii_graphic);
                return std::str::from_utf8(name).ok().filter(|_| visible);
            }
        }
    }
}

/// Cursor over plain bytes.
struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }
    fn up_to(&mut self, len: usize) -> Self {
        Self(self.0.get(..len).unwrap_or(self.0))
    }
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
}

/// Whether the bytes present are those of a record header. A segment may start anywhere
/// in the stream, and a header may be split between two segments.
fn starts_record(bytes: &[u8]) -> bool {
    match bytes {
        [] => false,
        [kind, version @ ..] => {
            (CHANGE_CIPHER_SPEC..=HEARTBEAT).contains(kind)
                && version.first().is_none_or(|major| *major == 3)
                && version.get(1).is_none_or(|minor| *minor <= 4)
        }
    }
}

fn record(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    encrypted: &mut bool,
) -> Result<(), Stop> {
    let kind = cx.u8(input, &CONTENT_TYPE)?;
    cx.u16(input, &RECORD_VERSION)?;
    let at = ByteRange::at(input.offset(), 2);
    let len = cx.u16(input, &RECORD_LENGTH)?;
    if len > MAX_RECORD {
        let kind =
            DiagnosticKind::InvalidLength { declared: len.into(), min: 0, max: MAX_RECORD.into() };
        return Err(cx.fail(kind, at));
    }
    within(cx, input, len.into(), |cx, body| match (kind, len) {
        (CHANGE_CIPHER_SPEC, 1) => {
            *encrypted = true;
            cx.u8(body, &CHANGE_CIPHER).map(drop)
        }
        (ALERT, 2) if !*encrypted => {
            cx.u8(body, &ALERT_LEVEL)?;
            cx.u8(body, &ALERT_DESCRIPTION).map(drop)
        }
        (ALERT, _) => opaque(cx, body, &ENCRYPTED_ALERT, len.into()),
        (HANDSHAKE, _) if is_readable(body.captured(), len, *encrypted) => {
            // A message may continue in the next record.
            *body = body.in_stream();
            while body.wire_len() > 0 {
                cx.group_from(&MESSAGE, StoredValue::None, body.offset(), |cx| {
                    let kind = cx.u8(body, &MESSAGE_TYPE)?;
                    let len = u24(cx, body, &MESSAGE_LENGTH)?;
                    within(cx, body, len, |cx, body| match kind {
                        CLIENT_HELLO | SERVER_HELLO => hello(cx, body, kind == SERVER_HELLO),
                        _ => opaque(cx, body, &MESSAGE_DATA, len),
                    })
                })?;
            }
            Ok(())
        }
        (HANDSHAKE, _) => opaque(cx, body, &HANDSHAKE_OPAQUE, len.into()),
        (HEARTBEAT, _) => opaque(cx, body, &HEARTBEAT_DATA, len.into()),
        (CHANGE_CIPHER_SPEC, _) => {
            let kind = DiagnosticKind::InvalidLength { declared: len.into(), min: 1, max: 1 };
            Err(cx.fail(kind, at))
        }
        (_, _) => opaque(cx, body, &APP_DATA, len.into()),
    })
}

/// Whether a handshake record starts with a message in clear. TLS does not mark encrypted
/// handshake records, so this relies on the type and length being plausible.
fn is_readable(bytes: &[u8], record_len: u16, encrypted: bool) -> bool {
    let Some(&[kind, a, b, c]) = bytes.first_chunk::<4>() else {
        return !encrypted && bytes.first().is_none_or(|k| handshake_name((*k).into()).is_some());
    };
    let len = u32::from_be_bytes([0, a, b, c]);
    let fits = len.saturating_add(4) <= record_len.into();
    match kind {
        HELLO_REQUEST => !encrypted && record_len == 4 && len == 0,
        // TLS 1.3 sends a dummy change cipher spec before a second hello (RFC 8446, D.4).
        CLIENT_HELLO | SERVER_HELLO if encrypted => fits,
        _ => !encrypted && len <= MAX_PLAUSIBLE_HANDSHAKE && handshake_name(kind.into()).is_some(),
    }
}

fn hello(cx: &mut DissectionContext<'_>, input: &mut Input<'_>, server: bool) -> Result<(), Stop> {
    cx.u16(input, &HELLO_VERSION)?;
    let random = raw(cx, input, &RANDOM, 32, StoredValue::Bytes)?;
    let retry = server && random == RETRY_RANDOM;
    let len = cx.u8(input, &SESSION_ID_LENGTH)?;
    raw(cx, input, &SESSION_ID, len.into(), StoredValue::Bytes)?;
    if server {
        cx.u16(input, &CIPHER_SUITE)?;
        cx.u8(input, &COMPRESSION)?;
    } else {
        let len = cx.u16(input, &CIPHER_SUITES_LENGTH)?;
        list_u16(cx, input, len.into(), &CIPHER_SUITE)?;
        let len = cx.u8(input, &COMPRESSIONS_LENGTH)?;
        within(cx, input, len.into(), |cx, list| {
            while list.wire_len() > 0 {
                cx.u8(list, &COMPRESSION)?;
            }
            Ok(())
        })?;
    }
    // Extensions are optional before TLS 1.3.
    if input.wire_len() == 0 {
        return Ok(());
    }
    let len = cx.u16(input, &EXTENSIONS_LENGTH)?;
    within(cx, input, len.into(), |cx, list| {
        while list.wire_len() > 0 {
            cx.group_from(&EXTENSION, StoredValue::None, list.offset(), |cx| {
                let kind = cx.u16(list, &EXTENSION_TYPE)?;
                let len = cx.u16(list, &EXTENSION_LENGTH)?;
                if len == 0 {
                    return Ok(());
                }
                within(cx, list, len.into(), |cx, body| {
                    extension(cx, body, kind, len, server, retry)
                })
            })?;
        }
        Ok(())
    })
}

fn list_u16(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    len: u32,
    spec: &'static FieldSpec,
) -> Result<(), Stop> {
    within(cx, input, len, |cx, list| {
        while list.wire_len() > 0 {
            cx.u16(list, spec)?;
        }
        Ok(())
    })
}

fn extension(
    cx: &mut DissectionContext<'_>,
    body: &mut Input<'_>,
    kind: u16,
    len: u16,
    server: bool,
    retry: bool,
) -> Result<(), Stop> {
    match kind {
        SERVER_NAME => {
            let len = cx.u16(body, &LIST_LENGTH)?;
            within(cx, body, len.into(), |cx, list| {
                while list.wire_len() > 0 {
                    cx.u8(list, &NAME_TYPE)?;
                    let len = cx.u16(list, &NAME_LENGTH)?;
                    raw(cx, list, &SNI, len.into(), StoredValue::Text)?;
                }
                Ok(())
            })
        }
        ALPN => {
            let len = cx.u16(body, &LIST_LENGTH)?;
            within(cx, body, len.into(), |cx, list| {
                while list.wire_len() > 0 {
                    let (len, _) = cx.take(list, 1)?;
                    let len = len.first().copied().unwrap_or(0);
                    raw(cx, list, &ALPN_PROTOCOL, len.into(), StoredValue::Text)?;
                }
                Ok(())
            })
        }
        SUPPORTED_GROUPS => {
            let len = cx.u16(body, &LIST_LENGTH)?;
            list_u16(cx, body, len.into(), &SUPPORTED_GROUP)
        }
        SUPPORTED_VERSIONS if server => cx.u16(body, &SUPPORTED_VERSION).map(drop),
        SUPPORTED_VERSIONS => {
            let len = cx.u8(body, &LIST_LENGTH)?;
            list_u16(cx, body, len.into(), &SUPPORTED_VERSION)
        }
        // A retry only names the group it wants.
        KEY_SHARE if retry => cx.u16(body, &KEY_SHARE_GROUP).map(drop),
        KEY_SHARE if server => key_share(cx, body),
        KEY_SHARE => {
            let len = cx.u16(body, &LIST_LENGTH)?;
            within(cx, body, len.into(), |cx, list| {
                while list.wire_len() > 0 {
                    key_share(cx, list)?;
                }
                Ok(())
            })
        }
        _ => opaque(cx, body, &EXTENSION_DATA, len.into()),
    }
}

fn key_share(cx: &mut DissectionContext<'_>, input: &mut Input<'_>) -> Result<(), Stop> {
    cx.group_from(&KEY_SHARE_ENTRY, StoredValue::None, input.offset(), |cx| {
        cx.u16(input, &KEY_SHARE_GROUP)?;
        let len = cx.u16(input, &KEY_LENGTH)?;
        opaque(cx, input, &KEY, len.into())
    })
}

/// Names of records and messages, separated by commas and without repetition.
struct Summary<'w> {
    out: &'w mut dyn fmt::Write,
    count: usize,
    last: Option<&'static str>,
}

impl Summary<'_> {
    /// False if the item must not be detailed further.
    fn item(&mut self, name: &'static str) -> Result<bool, fmt::Error> {
        if self.last == Some(name) || self.count > MAX_SUMMARY_ITEMS {
            return Ok(false);
        }
        self.last = Some(name);
        self.count += 1;
        if self.count > 1 {
            self.out.write_str(", ")?;
        }
        let cut = self.count > MAX_SUMMARY_ITEMS;
        self.out.write_str(if cut { "…" } else { name })?;
        Ok(!cut)
    }

    fn record(&mut self, record: FieldRef<'_>) -> fmt::Result {
        let Some(kind) = unsigned(first(record, &CONTENT_TYPE)).and_then(|k| u8::try_from(k).ok())
        else {
            return Ok(());
        };
        match kind {
            HANDSHAKE => {
                let mut messages =
                    record.children().filter(|f| std::ptr::eq(f.spec(), &MESSAGE)).peekable();
                if messages.peek().is_none() {
                    // Encrypted, or the middle of a message.
                    return self.item("Handshake Data").map(drop);
                }
                messages.try_for_each(|message| self.message(message))
            }
            ALERT => {
                let Some(description) = unsigned(first(record, &ALERT_DESCRIPTION)) else {
                    return self.item("Encrypted Alert").map(drop);
                };
                if self.item("Alert")? {
                    self.out.write_char(' ')?;
                    write_name(self.out, &ALERT_DESCRIPTION, description)?;
                }
                Ok(())
            }
            APPLICATION_DATA => self.item("Application Data").map(drop),
            _ => self.item(content_name(kind.into()).unwrap_or("Record")).map(drop),
        }
    }

    fn message(&mut self, message: FieldRef<'_>) -> fmt::Result {
        let Some(kind) = unsigned(first(message, &MESSAGE_TYPE)) else { return Ok(()) };
        let retry = kind == u64::from(SERVER_HELLO)
            && first(message, &RANDOM) == Some(FieldValue::Bytes(&RETRY_RANDOM));
        let name =
            if retry { "Hello Retry Request" } else { handshake_name(kind).unwrap_or("Handshake") };
        if self.item(name)?
            && let Some(FieldValue::Str(name)) = first(message, &SNI)
        {
            self.out.write_char(' ')?;
            write_text(self.out, name)?;
        }
        Ok(())
    }
}

/// Values reserved to exercise tolerance to unknown ones (RFC 8701).
fn is_grease(value: u64) -> bool {
    value & 0x0F0F == 0x0A0A && value >> 8 == value & 0xFF
}

fn content_name(value: u64) -> Option<&'static str> {
    Some(match value {
        20 => "Change Cipher Spec",
        21 => "Alert",
        22 => "Handshake",
        23 => "Application Data",
        24 => "Heartbeat",
        _ => return None,
    })
}

fn version_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x0300 => "SSL 3.0",
        0x0301 => "TLS 1.0",
        0x0302 => "TLS 1.1",
        0x0303 => "TLS 1.2",
        0x0304 => "TLS 1.3",
        v if is_grease(v) => "Reserved (GREASE)",
        _ => return None,
    })
}

fn handshake_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Hello Request",
        1 => "Client Hello",
        2 => "Server Hello",
        4 => "New Session Ticket",
        5 => "End Of Early Data",
        8 => "Encrypted Extensions",
        11 => "Certificate",
        12 => "Server Key Exchange",
        13 => "Certificate Request",
        14 => "Server Hello Done",
        15 => "Certificate Verify",
        16 => "Client Key Exchange",
        20 => "Finished",
        22 => "Certificate Status",
        24 => "Key Update",
        25 => "Compressed Certificate",
        _ => return None,
    })
}

fn level_name(value: u64) -> Option<&'static str> {
    match value {
        1 => Some("Warning"),
        2 => Some("Fatal"),
        _ => None,
    }
}

fn alert_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Close Notify",
        10 => "Unexpected Message",
        20 => "Bad Record MAC",
        21 => "Decryption Failed",
        22 => "Record Overflow",
        30 => "Decompression Failure",
        40 => "Handshake Failure",
        41 => "No Certificate",
        42 => "Bad Certificate",
        43 => "Unsupported Certificate",
        44 => "Certificate Revoked",
        45 => "Certificate Expired",
        46 => "Certificate Unknown",
        47 => "Illegal Parameter",
        48 => "Unknown CA",
        49 => "Access Denied",
        50 => "Decode Error",
        51 => "Decrypt Error",
        60 => "Export Restriction",
        70 => "Protocol Version",
        71 => "Insufficient Security",
        80 => "Internal Error",
        86 => "Inappropriate Fallback",
        90 => "User Canceled",
        100 => "No Renegotiation",
        109 => "Missing Extension",
        110 => "Unsupported Extension",
        111 => "Certificate Unobtainable",
        112 => "Unrecognized Name",
        113 => "Bad Certificate Status Response",
        114 => "Bad Certificate Hash Value",
        115 => "Unknown PSK Identity",
        116 => "Certificate Required",
        120 => "No Application Protocol",
        _ => return None,
    })
}

fn extension_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Server Name",
        1 => "Max Fragment Length",
        5 => "Status Request",
        10 => "Supported Groups",
        11 => "EC Point Formats",
        13 => "Signature Algorithms",
        14 => "Use SRTP",
        15 => "Heartbeat",
        16 => "ALPN",
        18 => "Signed Certificate Timestamp",
        21 => "Padding",
        22 => "Encrypt-then-MAC",
        23 => "Extended Master Secret",
        27 => "Compress Certificate",
        28 => "Record Size Limit",
        34 => "Delegated Credential",
        35 => "Session Ticket",
        41 => "Pre-Shared Key",
        42 => "Early Data",
        43 => "Supported Versions",
        44 => "Cookie",
        45 => "PSK Key Exchange Modes",
        47 => "Certificate Authorities",
        49 => "Post-Handshake Authentication",
        50 => "Signature Algorithms (Certificate)",
        51 => "Key Share",
        57 => "QUIC Transport Parameters",
        0xFE0D => "Encrypted Client Hello",
        0xFF01 => "Renegotiation Info",
        v if is_grease(v) => "Reserved (GREASE)",
        _ => return None,
    })
}

fn group_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x001D => "x25519",
        0x001E => "x448",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x0103 => "ffdhe6144",
        0x0104 => "ffdhe8192",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11EB => "SecP256r1MLKEM768",
        0x11EC => "X25519MLKEM768",
        0x11ED => "SecP384r1MLKEM1024",
        0x6399 => "X25519Kyber768Draft00",
        v if is_grease(v) => "Reserved (GREASE)",
        _ => return None,
    })
}

fn cipher_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x000A => "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        0x002F => "TLS_RSA_WITH_AES_128_CBC_SHA",
        0x0033 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
        0x0035 => "TLS_RSA_WITH_AES_256_CBC_SHA",
        0x0039 => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
        0x003C => "TLS_RSA_WITH_AES_128_CBC_SHA256",
        0x003D => "TLS_RSA_WITH_AES_256_CBC_SHA256",
        0x0067 => "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
        0x006B => "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
        0x009C => "TLS_RSA_WITH_AES_128_GCM_SHA256",
        0x009D => "TLS_RSA_WITH_AES_256_GCM_SHA384",
        0x009E => "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
        0x009F => "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
        0x00FF => "TLS_EMPTY_RENEGOTIATION_INFO_SCSV",
        0x1301 => "TLS_AES_128_GCM_SHA256",
        0x1302 => "TLS_AES_256_GCM_SHA384",
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256",
        0x1304 => "TLS_AES_128_CCM_SHA256",
        0x1305 => "TLS_AES_128_CCM_8_SHA256",
        0x5600 => "TLS_FALLBACK_SCSV",
        0xC009 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        0xC00A => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        0xC013 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        0xC014 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        0xC023 => "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        0xC024 => "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
        0xC027 => "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        0xC028 => "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        0xC02B => "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        0xC02C => "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        0xC02F => "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        0xC030 => "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        0xCCA8 => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCA9 => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        0xCCAA => "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        v if is_grease(v) => "Reserved (GREASE)",
        _ => return None,
    })
}
