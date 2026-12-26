//! TCP (RFC 9293), with the AE flag of RFC 9768 and the options of RFC 7323 and 2018.

use crate::{
    checksum,
    options::{Format, Options, RawOption, read},
};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const MIN_HEADER: u32 = 20;
const IP_PROTOCOL: u8 = 6;
/// Largest window scale (RFC 7323 section 2.3).
const MAX_WINDOW_SHIFT: u8 = 14;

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
/// Options: the raw bytes, with one child per option.
pub static OPTIONS: FieldSpec = FieldSpec::new("tcp.options", "Options", FieldKind::Bytes);
/// One option; the value is its kind.
pub static OPTION_KIND: FieldSpec =
    FieldSpec::new("tcp.option_kind", "Option", DEC).with_names(option_name);
/// Length of an option, kind and length included.
pub static OPTION_LENGTH: FieldSpec = FieldSpec::new("tcp.option_len", "Option Length", DEC);
/// Data of an option that is not decoded further.
pub static OPTION_DATA: FieldSpec =
    FieldSpec::new("tcp.option_data", "Option Data", FieldKind::Bytes);
/// Maximum segment size.
pub static MSS: FieldSpec = FieldSpec::new("tcp.options.mss_val", "Maximum Segment Size", DEC);
/// Window scale, as a shift count.
pub static WINDOW_SHIFT: FieldSpec =
    FieldSpec::new("tcp.options.wscale.shift", "Window Scale Shift", DEC);
/// Factor to apply to the windows of the sender: 2 to the power of the shift.
pub static WINDOW_MULTIPLIER: FieldSpec =
    FieldSpec::new("tcp.options.wscale.multiplier", "Window Multiplier", DEC);
/// First sequence number of a SACK block.
pub static SACK_LEFT: FieldSpec = FieldSpec::new("tcp.options.sack_le", "SACK Left Edge", DEC);
/// Sequence number following a SACK block.
pub static SACK_RIGHT: FieldSpec = FieldSpec::new("tcp.options.sack_re", "SACK Right Edge", DEC);
/// Timestamp of the sender.
pub static TIMESTAMP_VALUE: FieldSpec =
    FieldSpec::new("tcp.options.timestamp.tsval", "Timestamp Value", DEC);
/// Timestamp being echoed.
pub static TIMESTAMP_ECHO: FieldSpec =
    FieldSpec::new("tcp.options.timestamp.tsecr", "Timestamp Echo Reply", DEC);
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
        &OPTION_KIND,
        &OPTION_LENGTH,
        &OPTION_DATA,
        &MSS,
        &WINDOW_SHIFT,
        &WINDOW_MULTIPLIER,
        &SACK_LEFT,
        &SACK_RIGHT,
        &TIMESTAMP_VALUE,
        &TIMESTAMP_ECHO,
        &PAYLOAD_LENGTH,
    ],
};

fn option_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "End of options",
        1 => "No operation",
        2 => "Maximum segment size",
        3 => "Window scale",
        4 => "SACK permitted",
        5 => "SACK",
        8 => "Timestamps",
        19 => "MD5 signature",
        28 => "User timeout",
        29 => "Authentication",
        30 => "Multipath TCP",
        34 => "Fast Open cookie",
        _ => return None,
    })
}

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
        let segment = input;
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
        let sum = checksum::transport_sum(segment, IP_PROTOCOL, segment.wire_len());
        let status = checksum::judge_transport(cx, found, sum);
        checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, found, status);
        cx.u16(&mut input, &URGENT_POINTER)?;

        let Some(options_len) = header_len.checked_sub(MIN_HEADER) else {
            let kind = DiagnosticKind::LengthOutOfRange {
                what: "header length",
                declared: header_len,
                min: MIN_HEADER,
                max: 60,
            };
            return Err(cx.fail(kind, header_len_range));
        };
        if options_len > 0 {
            let (bytes, range) = cx.take(&mut input, options_len)?;
            cx.group(&OPTIONS, StoredValue::Bytes(range), range, |cx| {
                let mut options = Options::new(bytes, range, Format::Whole);
                while let Some(option) = options.next(cx) {
                    emit_option(cx, &option);
                }
            });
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

fn emit_option(cx: &mut DissectionContext<'_>, option: &RawOption<'_>) {
    let number = |value: u32| StoredValue::Unsigned(value.into());
    cx.group(&OPTION_KIND, number(option.kind.into()), option.range, |cx| {
        if let Some((length, range)) = option.length_field() {
            cx.add(&OPTION_LENGTH, length, range);
        }
        let decoded = match option.kind {
            0 | 1 => Some(()),
            2 => option.exact(cx, "MSS option length").map(|mss| {
                let value = number(u16::from_be_bytes(mss).into());
                cx.add(&MSS, value, option.data_range());
            }),
            3 => option.exact(cx, "window scale option length").map(|[shift]| {
                let range = option.data_range();
                cx.add(&WINDOW_SHIFT, number(shift.into()), range);
                if shift > MAX_WINDOW_SHIFT {
                    let text = "window scale is above 14, receivers use 14";
                    cx.report(DiagnosticKind::Anomaly(text), range);
                }
                cx.add(&WINDOW_MULTIPLIER, number(1 << shift.min(MAX_WINDOW_SHIFT)), range);
            }),
            4 => option.exact::<0>(cx, "SACK permitted option length").map(|_| ()),
            5 => emit_sack(cx, option),
            8 => {
                option.exact::<8>(cx, "timestamps option length").map(|[a, b, c, d, rest @ ..]| {
                    let value = number(u32::from_be_bytes([a, b, c, d]));
                    cx.add(&TIMESTAMP_VALUE, value, option.at(0, 4));
                    cx.add(&TIMESTAMP_ECHO, number(u32::from_be_bytes(rest)), option.at(4, 4));
                })
            }
            _ => None,
        };
        if decoded.is_none() && !option.data.is_empty() {
            let range = option.data_range();
            cx.add(&OPTION_DATA, StoredValue::Bytes(range), range);
        }
    });
}

/// SACK blocks (RFC 2018): pairs of sequence numbers, one at least.
fn emit_sack(cx: &mut DissectionContext<'_>, option: &RawOption<'_>) -> Option<()> {
    if option.data.is_empty() || !option.data.len().is_multiple_of(8) {
        let text = "SACK option does not hold a whole number of blocks";
        cx.report(DiagnosticKind::Malformed(text), option.range);
        return None;
    }
    let mut offset = 0;
    for (at, field) in
        (0..option.data.len()).step_by(4).zip([&SACK_LEFT, &SACK_RIGHT].into_iter().cycle())
    {
        let edge = u32::from_be_bytes(read(option.data, at)?);
        cx.add(field, StoredValue::Unsigned(edge.into()), option.at(offset, 4));
        offset += 4;
    }
    Some(())
}
