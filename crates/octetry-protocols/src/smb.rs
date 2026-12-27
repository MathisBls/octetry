//! SMB 2 and 3 headers (MS-SMB2 sections 2.1 and 2.2.1), and recognition of SMB 1.

use crate::support::{opaque, raw, u24, unsigned};
use octetry_core::{
    Base, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const HEADER_LEN: u32 = 64;
const IS_RESPONSE: u32 = 0x01;
const IS_ASYNC: u32 = 0x02;
const IS_SIGNED: u32 = 0x08;
/// Messages read in one segment.
const MAX_MESSAGES: usize = 64;

/// Length announced before each group of messages.
pub static LENGTH: FieldSpec = FieldSpec::new("smb2.length", "Length", DEC);
/// One message.
pub static MESSAGE: FieldSpec = FieldSpec::new("smb2.message", "Message", FieldKind::Group);
/// Mark of the family.
pub static MARK: FieldSpec =
    FieldSpec::new("smb2.protocol_id", "Protocol Mark", HEX).with_names(mark_name);
/// Credits used by the message.
pub static CREDIT_CHARGE: FieldSpec = FieldSpec::new("smb2.credit.charge", "Credit Charge", DEC);
/// Result, in an answer.
pub static STATUS: FieldSpec =
    FieldSpec::new("smb2.nt_status", "Status", HEX).with_names(status_name);
/// What is asked.
pub static COMMAND: FieldSpec = FieldSpec::new("smb2.cmd", "Command", DEC).with_names(command_name);
/// Credits asked or given.
pub static CREDITS: FieldSpec = FieldSpec::new("smb2.credits", "Credits", DEC);
/// All flags.
pub static FLAGS: FieldSpec = FieldSpec::new("smb2.flags", "Flags", HEX);
/// The message is an answer.
pub static RESPONSE: FieldSpec = FieldSpec::new("smb2.flags.response", "Response", FieldKind::Bool);
/// The message is signed.
pub static SIGNED: FieldSpec = FieldSpec::new("smb2.flags.signature", "Signed", FieldKind::Bool);
/// Number of the message.
pub static MESSAGE_ID: FieldSpec = FieldSpec::new("smb2.msg_id", "Message ID", DEC);
/// Share, once connected.
pub static TREE: FieldSpec = FieldSpec::new("smb2.tid", "Tree ID", HEX);
/// Number of a long operation, in place of the share.
pub static ASYNC_ID: FieldSpec = FieldSpec::new("smb2.aid", "Async ID", HEX);
/// Session.
pub static SESSION: FieldSpec = FieldSpec::new("smb2.sesid", "Session ID", HEX);
/// Signature.
pub static SIGNATURE: FieldSpec = FieldSpec::new("smb2.signature", "Signature", FieldKind::Bytes);
/// Content of the message.
pub static BODY: FieldSpec = FieldSpec::new("smb2.data", "Content", FieldKind::Bytes);

/// Protocol description.
pub static SMB: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("smb2", "Server Message Block", FieldKind::Protocol),
    short_name: "SMB",
    fields: &[
        &LENGTH,
        &MESSAGE,
        &MARK,
        &CREDIT_CHARGE,
        &STATUS,
        &COMMAND,
        &CREDITS,
        &FLAGS,
        &RESPONSE,
        &SIGNED,
        &MESSAGE_ID,
        &TREE,
        &ASYNC_ID,
        &SESSION,
        &SIGNATURE,
        &BODY,
    ],
};

fn mark_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0xFE => "SMB 2 or 3",
        0xFD => "SMB 3, encrypted",
        0xFC => "SMB 3, compressed",
        0xFF => "SMB 1",
        _ => return None,
    })
}

fn command_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Negotiate",
        1 => "Session setup",
        2 => "Logoff",
        3 => "Tree connect",
        4 => "Tree disconnect",
        5 => "Create",
        6 => "Close",
        7 => "Flush",
        8 => "Read",
        9 => "Write",
        10 => "Lock",
        11 => "Ioctl",
        12 => "Cancel",
        13 => "Echo",
        14 => "Query directory",
        15 => "Change notify",
        16 => "Query info",
        17 => "Set info",
        18 => "Oplock break",
        _ => return None,
    })
}

fn status_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Success",
        0x0000_0103 => "Pending",
        0x8000_0005 => "Buffer overflow",
        0x8000_0006 => "No more files",
        0xC000_000D => "Invalid parameter",
        0xC000_0016 => "More processing required",
        0xC000_0022 => "Access denied",
        0xC000_0034 => "Object name not found",
        0xC000_0043 => "Sharing violation",
        0xC000_006D => "Logon failure",
        0xC000_00BB => "Not supported",
        0xC000_00CC => "Bad network name",
        _ => return None,
    })
}

/// SMB dissector.
pub struct Smb;

impl Dissector for Smb {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&SMB)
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
            cx.take(&mut input, 1)?;
            let len = u24(cx, &mut input, &LENGTH)?;
            let mut group = input.truncate(len);
            let mark = group.captured().first().copied().unwrap_or_default();
            if mark != 0xFE {
                let (_, range) = cx.take(&mut group, 4)?;
                cx.add(&MARK, StoredValue::Unsigned(mark.into()), range);
                let is_secret = mark == 0xFD;
                let reason =
                    if is_secret { OpaqueReason::Encrypted } else { OpaqueReason::Unsupported };
                return Ok(Next::Opaque(reason, group));
            }
            // Several messages may be chained in a group. Each step goes forward by at
            // least a header, and the group is shorter than 2^24 bytes.
            while group.wire_len() > 0 {
                let size = cx.group_from(&MESSAGE, StoredValue::None, group.offset(), |cx| {
                    message(cx, group)
                })?;
                cx.take(&mut group, size)?;
            }
            cx.take(&mut input, len)?;
        }
        Err(cx.fail(DiagnosticKind::ResourceLimit, input.range()))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let all = || layer.root().into_iter().flat_map(|root| root.descendants());
        let find = |spec| all().find(|f| std::ptr::eq(f.spec(), spec)).map(|f| f.value());
        let Some(command) = unsigned(find(&COMMAND)) else {
            return match unsigned(find(&MARK)).and_then(mark_name) {
                Some(name) => out.write_str(name),
                None => Ok(()),
            };
        };
        match command_name(command) {
            Some(name) => out.write_str(name)?,
            None => write!(out, "Command {command}")?,
        }
        if find(&RESPONSE) != Some(FieldValue::Bool(true)) {
            return out.write_str(" request");
        }
        out.write_str(" response")?;
        match unsigned(find(&STATUS)) {
            None | Some(0) => Ok(()),
            Some(status) => match status_name(status) {
                Some(name) => write!(out, ", {name}"),
                None => write!(out, ", status 0x{status:08x}"),
            },
        }
    }
}

/// A zero, a length, then one of four marks.
fn starts_message(bytes: &[u8]) -> bool {
    matches!(bytes, [0, _, _, _, 0xFC..=0xFF, b'S', b'M', b'B', ..])
}

/// Decodes the message at the start of `group` and returns its size.
fn message(cx: &mut DissectionContext<'_>, group: Input<'_>) -> Result<u32, Stop> {
    let mut input = group;
    let (mark, range) = cx.array::<4>(&mut input, &MARK)?;
    if mark != *b"\xFESMB" {
        return Err(cx.fail(DiagnosticKind::MalformedField, range));
    }
    cx.add(&MARK, StoredValue::Unsigned(0xFE), range);
    // Size of the header, always 64.
    cx.take(&mut input, 2)?;
    little(cx, &mut input, &CREDIT_CHARGE, u16::from_le_bytes)?;
    // Only an answer has a status, and the flags come later.
    let (status, status_range) = cx.array(&mut input, &STATUS)?;
    let flags = input.captured().get(4..8).and_then(|raw| raw.try_into().ok());
    if flags.is_some_and(|raw| u32::from_le_bytes(raw) & IS_RESPONSE != 0) {
        let status = u32::from_le_bytes(status);
        cx.add(&STATUS, StoredValue::Unsigned(status.into()), status_range);
    }
    little(cx, &mut input, &COMMAND, u16::from_le_bytes)?;
    little(cx, &mut input, &CREDITS, u16::from_le_bytes)?;
    let (raw_flags, range) = cx.array(&mut input, &FLAGS)?;
    let flags = u32::from_le_bytes(raw_flags);
    cx.group(&FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
        cx.add(&RESPONSE, StoredValue::Bool(flags & IS_RESPONSE != 0), range);
        cx.add(&SIGNED, StoredValue::Bool(flags & IS_SIGNED != 0), range);
    });
    let (next, range) = cx.array(&mut input, &BODY)?;
    let next = u32::from_le_bytes(next);
    let size = if next == 0 { group.wire_len() } else { next };
    if size < HEADER_LEN || size > group.wire_len() {
        let kind = DiagnosticKind::LengthOutOfRange {
            what: "message length",
            declared: size,
            min: HEADER_LEN,
            max: group.wire_len(),
        };
        return Err(cx.fail(kind, range));
    }
    little(cx, &mut input, &MESSAGE_ID, u64::from_le_bytes)?;
    if flags & IS_ASYNC != 0 {
        little(cx, &mut input, &ASYNC_ID, u64::from_le_bytes)?;
    } else {
        cx.take(&mut input, 4)?;
        little(cx, &mut input, &TREE, u32::from_le_bytes)?;
    }
    little(cx, &mut input, &SESSION, u64::from_le_bytes)?;
    raw(cx, &mut input, &SIGNATURE, 16, StoredValue::Bytes)?;
    opaque(cx, &mut input, &BODY, size.saturating_sub(HEADER_LEN))?;
    Ok(size)
}

/// Reads and emits an integer whose lowest byte comes first.
fn little<const N: usize, T: Into<u64>>(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    field: &'static FieldSpec,
    read: fn([u8; N]) -> T,
) -> Result<(), Stop> {
    let (raw, range) = cx.array(input, field)?;
    cx.add(field, StoredValue::Unsigned(read(raw).into()), range);
    Ok(())
}
