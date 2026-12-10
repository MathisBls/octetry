//! TCP (RFC 9293), with the AE flag of RFC 9768.

use crate::checksum::{self, ChecksumStatus};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const MIN_HEADER: u32 = 20;

/// Source port.
pub static SOURCE_PORT: FieldSpec =
    FieldSpec::new("tcp.srcport", "Source Port", FieldKind::Port).with_aliases(&["tcp.port"]);
/// Destination port.
pub static DESTINATION_PORT: FieldSpec =
    FieldSpec::new("tcp.dstport", "Destination Port", FieldKind::Port).with_aliases(&["tcp.port"]);
/// Sequence number, as transmitted.
pub static SEQUENCE: FieldSpec = FieldSpec::new("tcp.seq", "Sequence Number", DEC);
/// Acknowledgment number, as transmitted.
pub static ACKNOWLEDGMENT: FieldSpec = FieldSpec::new("tcp.ack", "Acknowledgment Number", DEC);
/// Header length in bytes (data offset × 4).
pub static HEADER_LENGTH: FieldSpec = FieldSpec::new("tcp.hdr_len", "Header Length", DEC);
/// The nine flag bits.
pub static FLAGS: FieldSpec = FieldSpec::new("tcp.flags", "Flags", HEX);
/// Accurate ECN, formerly the ECN nonce sum (NS).
pub static FLAG_AE: FieldSpec =
    FieldSpec::new("tcp.flags.ae", "Accurate ECN", FieldKind::Bool).with_aliases(&["tcp.flags.ns"]);
/// Congestion window reduced.
pub static FLAG_CWR: FieldSpec =
    FieldSpec::new("tcp.flags.cwr", "Congestion Window Reduced", FieldKind::Bool);
/// ECN echo.
pub static FLAG_ECE: FieldSpec = FieldSpec::new("tcp.flags.ece", "ECN-Echo", FieldKind::Bool);
/// Urgent.
pub static FLAG_URG: FieldSpec = FieldSpec::new("tcp.flags.urg", "Urgent", FieldKind::Bool);
/// Acknowledgment.
pub static FLAG_ACK: FieldSpec = FieldSpec::new("tcp.flags.ack", "Acknowledgment", FieldKind::Bool);
/// Push.
pub static FLAG_PSH: FieldSpec = FieldSpec::new("tcp.flags.push", "Push", FieldKind::Bool);
/// Reset.
pub static FLAG_RST: FieldSpec = FieldSpec::new("tcp.flags.reset", "Reset", FieldKind::Bool);
/// Synchronize.
pub static FLAG_SYN: FieldSpec = FieldSpec::new("tcp.flags.syn", "Syn", FieldKind::Bool);
/// Finish.
pub static FLAG_FIN: FieldSpec = FieldSpec::new("tcp.flags.fin", "Fin", FieldKind::Bool);
/// Window size, before scaling.
pub static WINDOW: FieldSpec = FieldSpec::new("tcp.window_size_value", "Window", DEC);
/// Checksum.
pub static CHECKSUM: FieldSpec = FieldSpec::new("tcp.checksum", "Checksum", HEX);
/// What is known about the checksum.
pub static CHECKSUM_STATUS: FieldSpec =
    FieldSpec::new("tcp.checksum.status", "Checksum Status", DEC).with_names(checksum::status_name);
/// Urgent pointer.
pub static URGENT_POINTER: FieldSpec = FieldSpec::new("tcp.urgent_pointer", "Urgent Pointer", DEC);
/// Options, not decoded.
pub static OPTIONS: FieldSpec = FieldSpec::new("tcp.options", "Options", FieldKind::Bytes);
/// Payload length on the wire. Computed: it maps to no bytes.
pub static PAYLOAD_LENGTH: FieldSpec = FieldSpec::new("tcp.len", "Payload Length", DEC);

/// Protocol description.
pub static TCP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("tcp", "Transmission Control Protocol", FieldKind::Protocol),
    short_name: "TCP",
    fields: &[
        &SOURCE_PORT,
        &DESTINATION_PORT,
        &SEQUENCE,
        &ACKNOWLEDGMENT,
        &HEADER_LENGTH,
        &FLAGS,
        &FLAG_AE,
        &FLAG_CWR,
        &FLAG_ECE,
        &FLAG_URG,
        &FLAG_ACK,
        &FLAG_PSH,
        &FLAG_RST,
        &FLAG_SYN,
        &FLAG_FIN,
        &WINDOW,
        &CHECKSUM,
        &CHECKSUM_STATUS,
        &URGENT_POINTER,
        &OPTIONS,
        &PAYLOAD_LENGTH,
    ],
};

/// Mask, field and summary name of each flag, high bit first.
static FLAG_BITS: [(u16, &FieldSpec, &str); 9] = [
    (0x100, &FLAG_AE, "AE"),
    (0x080, &FLAG_CWR, "CWR"),
    (0x040, &FLAG_ECE, "ECE"),
    (0x020, &FLAG_URG, "URG"),
    (0x010, &FLAG_ACK, "ACK"),
    (0x008, &FLAG_PSH, "PSH"),
    (0x004, &FLAG_RST, "RST"),
    (0x002, &FLAG_SYN, "SYN"),
    (0x001, &FLAG_FIN, "FIN"),
];

/// TCP dissector.
pub struct Tcp;

impl Dissector for Tcp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&TCP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let src = cx.u16(&mut input, &SOURCE_PORT)?;
        let dst = cx.u16(&mut input, &DESTINATION_PORT)?;
        cx.set_ports(src, dst);
        cx.u32(&mut input, &SEQUENCE)?;
        cx.u32(&mut input, &ACKNOWLEDGMENT)?;

        let (raw, range) = cx.array(&mut input, &HEADER_LENGTH)?;
        let word = u16::from_be_bytes(raw);
        let header_len = u32::from(word >> 12) * 4;
        let header_len_range = ByteRange::at(range.start(), 1);
        cx.add(&HEADER_LENGTH, StoredValue::Unsigned(header_len.into()), header_len_range);
        if word & 0x0E00 != 0 {
            cx.report(DiagnosticKind::Anomaly("reserved TCP bits are set"), header_len_range);
        }
        emit_flags(cx, word & 0x01FF, range);

        cx.u16(&mut input, &WINDOW)?;
        let (raw, range) = cx.array(&mut input, &CHECKSUM)?;
        let found = (u16::from_be_bytes(raw), range);
        checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, found, ChecksumStatus::Unverified);
        cx.u16(&mut input, &URGENT_POINTER)?;

        let Some(options_len) = header_len.checked_sub(MIN_HEADER) else {
            let kind =
                DiagnosticKind::InvalidLength { declared: header_len, min: MIN_HEADER, max: 60 };
            return Err(cx.fail(kind, header_len_range));
        };
        if options_len > 0 {
            let (_, range) = cx.take(&mut input, options_len)?;
            cx.add(&OPTIONS, StoredValue::Bytes(range), range);
        }
        let payload_len = StoredValue::Unsigned(input.wire_len().into());
        cx.add(&PAYLOAD_LENGTH, payload_len, ByteRange::at(input.offset(), 0));

        // The well-known port is usually the lower one.
        let routes = [Route::TcpPort(src.min(dst)), Route::TcpPort(src.max(dst))];
        Ok(Next::Guess(routes, input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let number = |field| match layer.get(field) {
            Some(FieldValue::Unsigned(value)) => Some(value),
            _ => None,
        };
        if let (Some(src), Some(dst)) = (number(&SOURCE_PORT), number(&DESTINATION_PORT)) {
            write!(out, "{src} → {dst}")?;
        }
        if let Some(flags) = number(&FLAGS) {
            for (mask, _, name) in FLAG_BITS.iter().rev() {
                if flags & u64::from(*mask) != 0 {
                    write!(out, " {name}")?;
                }
            }
        }
        if let Some(len @ 1..) = number(&PAYLOAD_LENGTH) {
            write!(out, " Len={len}")?;
        }
        Ok(())
    }
}

fn emit_flags(cx: &mut DissectionContext<'_>, flags: u16, range: ByteRange) {
    // AE sits in the first byte, next to the data offset; the others in the second.
    let second = ByteRange::at(range.start().saturating_add(1), 1);
    cx.group(&FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
        for (mask, field, _) in &FLAG_BITS {
            let at = if *mask > 0xFF { ByteRange::at(range.start(), 1) } else { second };
            cx.add(field, StoredValue::Bool(flags & mask != 0), at);
        }
    });
}
