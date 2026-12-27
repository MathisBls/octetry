//! WireGuard messages (protocol description at wireguard.com/protocol).

use crate::support::{raw, unsigned};
use octetry_core::{
    Base, ByteRange, DissectionContext, Dissector, FieldKind, FieldSpec, Input, LayerView, Next,
    OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const INITIATION: u8 = 1;
const RESPONSE: u8 = 2;
const COOKIE: u8 = 3;
const DATA: u8 = 4;
/// Header and authentication code of a data message.
const EMPTY_DATA_LEN: u32 = 32;

/// Message type.
pub static TYPE: FieldSpec =
    FieldSpec::new("wg.type", "Type", FieldKind::Unsigned(Base::Dec)).with_names(type_name);
/// Number that the sender chose for the session.
pub static SENDER: FieldSpec = FieldSpec::new("wg.sender", "Sender Index", HEX);
/// Number that the receiver chose for the session.
pub static RECEIVER: FieldSpec = FieldSpec::new("wg.receiver", "Receiver Index", HEX);
/// Temporary public key.
pub static EPHEMERAL: FieldSpec = FieldSpec::new("wg.ephemeral", "Ephemeral Key", FieldKind::Bytes);
/// Public key of the sender, encrypted.
pub static STATIC: FieldSpec =
    FieldSpec::new("wg.encrypted_static", "Encrypted Static Key", FieldKind::Bytes);
/// Time of the message, encrypted.
pub static TIMESTAMP: FieldSpec =
    FieldSpec::new("wg.encrypted_timestamp", "Encrypted Timestamp", FieldKind::Bytes);
/// Proof that the response is authentic.
pub static EMPTY: FieldSpec =
    FieldSpec::new("wg.encrypted_empty", "Encrypted Nothing", FieldKind::Bytes);
/// First authentication code.
pub static MAC1: FieldSpec = FieldSpec::new("wg.mac1", "MAC 1", FieldKind::Bytes);
/// Second authentication code, zero except under load.
pub static MAC2: FieldSpec = FieldSpec::new("wg.mac2", "MAC 2", FieldKind::Bytes);
/// Random number used to encrypt the cookie.
pub static NONCE: FieldSpec = FieldSpec::new("wg.nonce", "Nonce", FieldKind::Bytes);
/// Cookie, encrypted.
pub static ENCRYPTED_COOKIE: FieldSpec =
    FieldSpec::new("wg.encrypted_cookie", "Encrypted Cookie", FieldKind::Bytes);
/// Number of the data message.
pub static COUNTER: FieldSpec =
    FieldSpec::new("wg.counter", "Counter", FieldKind::Unsigned(Base::Dec));
/// True for a data message that carries nothing.
pub static KEEPALIVE: FieldSpec = FieldSpec::new("wg.keepalive", "Keepalive", FieldKind::Bool);

/// Protocol description.
pub static WIREGUARD: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("wg", "WireGuard", FieldKind::Protocol),
    short_name: "WireGuard",
    fields: &[
        &TYPE,
        &SENDER,
        &RECEIVER,
        &EPHEMERAL,
        &STATIC,
        &TIMESTAMP,
        &EMPTY,
        &MAC1,
        &MAC2,
        &NONCE,
        &ENCRYPTED_COOKIE,
        &COUNTER,
        &KEEPALIVE,
    ],
};

fn type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        1 => "Handshake initiation",
        2 => "Handshake response",
        3 => "Cookie reply",
        4 => "Data",
        _ => return None,
    })
}

/// WireGuard dissector.
pub struct WireGuard;

impl Dissector for WireGuard {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&WIREGUARD)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        // Three reserved bytes follow the type, and all sizes but one are fixed.
        let len = input.wire_len();
        match input.captured() {
            [INITIATION, 0, 0, 0, ..] => len == 148,
            [RESPONSE, 0, 0, 0, ..] => len == 92,
            [COOKIE, 0, 0, 0, ..] => len == 64,
            [DATA, 0, 0, 0, ..] => len >= EMPTY_DATA_LEN,
            _ => false,
        }
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let is_empty = input.wire_len() == EMPTY_DATA_LEN;
        let kind = cx.u8(&mut input, &TYPE)?;
        cx.take(&mut input, 3)?;
        let secrets: &[(&'static FieldSpec, u32)] = match kind {
            INITIATION => {
                index(cx, &mut input, &SENDER)?;
                &[(&EPHEMERAL, 32), (&STATIC, 48), (&TIMESTAMP, 28), (&MAC1, 16), (&MAC2, 16)]
            }
            RESPONSE => {
                index(cx, &mut input, &SENDER)?;
                index(cx, &mut input, &RECEIVER)?;
                &[(&EPHEMERAL, 32), (&EMPTY, 16), (&MAC1, 16), (&MAC2, 16)]
            }
            COOKIE => {
                index(cx, &mut input, &RECEIVER)?;
                &[(&NONCE, 24), (&ENCRYPTED_COOKIE, 32)]
            }
            DATA => {
                index(cx, &mut input, &RECEIVER)?;
                let (raw, range) = cx.array(&mut input, &COUNTER)?;
                cx.add(&COUNTER, StoredValue::Unsigned(u64::from_le_bytes(raw)), range);
                // Deduced from the size: no byte says it.
                let at = ByteRange::at(input.offset(), 0);
                cx.add(&KEEPALIVE, StoredValue::Bool(is_empty), at);
                return Ok(Next::Opaque(OpaqueReason::Encrypted, input));
            }
            _ => return Ok(Next::Opaque(OpaqueReason::Unsupported, input)),
        };
        for (field, len) in secrets {
            raw(cx, &mut input, field, *len, StoredValue::Bytes)?;
        }
        Ok(if input.wire_len() == 0 { Next::Done } else { Next::Opaque(OpaqueReason::Data, input) })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(kind) = unsigned(layer.get(&TYPE)) else { return Ok(()) };
        match type_name(kind) {
            Some(name) => out.write_str(name)?,
            None => write!(out, "Type {kind}")?,
        }
        match unsigned(layer.get(&COUNTER)) {
            Some(counter) => write!(out, ", counter {counter}"),
            None => Ok(()),
        }
    }
}

/// Unlike most protocols, WireGuard puts the lowest byte first.
fn index(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    field: &'static FieldSpec,
) -> Result<(), Stop> {
    let (raw, range) = cx.array(input, field)?;
    cx.add(field, StoredValue::Unsigned(u32::from_le_bytes(raw).into()), range);
    Ok(())
}
