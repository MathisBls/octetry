//! RTP (RFC 3550 section 5.1): sound and video in real time.

use crate::support::{opaque, unsigned};
use octetry_core::{
    Base, DissectionContext, Dissector, FieldKind, FieldSpec, Input, LayerView, Next, OpaqueReason,
    ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);

/// Version.
pub static VERSION: FieldSpec = FieldSpec::new("rtp.version", "Version", DEC);
/// Padding follows the content.
pub static PADDING: FieldSpec = FieldSpec::new("rtp.padding", "Padding", FieldKind::Bool);
/// A header extension follows.
pub static HAS_EXTENSION: FieldSpec = FieldSpec::new("rtp.ext", "Extension", FieldKind::Bool);
/// Number of contributing sources.
pub static SOURCE_COUNT: FieldSpec = FieldSpec::new("rtp.cc", "Contributing Sources", DEC);
/// Start of a sentence, or end of an image.
pub static MARKER: FieldSpec = FieldSpec::new("rtp.marker", "Marker", FieldKind::Bool);
/// Format of the content.
pub static FORMAT: FieldSpec =
    FieldSpec::new("rtp.p_type", "Payload Type", DEC).with_names(format_name);
/// Sequence number.
pub static SEQUENCE: FieldSpec = FieldSpec::new("rtp.seq", "Sequence Number", DEC);
/// Time of the first sample.
pub static TIMESTAMP: FieldSpec = FieldSpec::new("rtp.timestamp", "Timestamp", DEC);
/// Stream.
pub static SOURCE: FieldSpec = FieldSpec::new("rtp.ssrc", "Synchronization Source", HEX);
/// Stream mixed into this one.
pub static CONTRIBUTOR: FieldSpec = FieldSpec::new("rtp.csrc", "Contributing Source", HEX);
/// Kind of extension.
pub static EXTENSION_PROFILE: FieldSpec =
    FieldSpec::new("rtp.ext.profile", "Extension Profile", HEX);
/// Length of the extension.
pub static EXTENSION_LEN: FieldSpec =
    FieldSpec::new("rtp.ext.len", "Extension Length (32-bit words)", DEC);
/// Extension.
pub static EXTENSION: FieldSpec =
    FieldSpec::new("rtp.ext.data", "Extension Data", FieldKind::Bytes);

/// Protocol description.
pub static RTP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("rtp", "Real-time Transport Protocol", FieldKind::Protocol),
    short_name: "RTP",
    fields: &[
        &VERSION,
        &PADDING,
        &HAS_EXTENSION,
        &SOURCE_COUNT,
        &MARKER,
        &FORMAT,
        &SEQUENCE,
        &TIMESTAMP,
        &SOURCE,
        &CONTRIBUTOR,
        &EXTENSION_PROFILE,
        &EXTENSION_LEN,
        &EXTENSION,
    ],
};

/// Formats fixed by RFC 3551. The others are agreed on in another protocol.
fn format_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Sound, G.711 μ-law",
        3 => "Sound, GSM",
        8 => "Sound, G.711 A-law",
        9 => "Sound, G.722",
        18 => "Sound, G.729",
        26 => "Video, JPEG",
        31 => "Video, H.261",
        32 => "Video, MPEG",
        33 => "MPEG transport stream",
        34 => "Video, H.263",
        96..=127 => "Agreed on by the call",
        _ => return None,
    })
}

/// RTP dissector.
pub struct Rtp;

impl Dissector for Rtp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&RTP)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        // Types 72 to 76 would be RTCP, which shares the version.
        matches!(input.captured(), [first, second, ..]
            if first >> 6 == 2 && !(72..=76).contains(&(second & 0x7F)))
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let ([first], range) = cx.array(&mut input, &VERSION)?;
        cx.add(&VERSION, StoredValue::Unsigned((first >> 6).into()), range);
        cx.add(&PADDING, StoredValue::Bool(first & 0x20 != 0), range);
        cx.add(&HAS_EXTENSION, StoredValue::Bool(first & 0x10 != 0), range);
        cx.add(&SOURCE_COUNT, StoredValue::Unsigned((first & 0xF).into()), range);
        if first >> 6 != 2 {
            return Ok(Next::Opaque(OpaqueReason::Unsupported, input));
        }
        let ([second], range) = cx.array(&mut input, &FORMAT)?;
        cx.add(&MARKER, StoredValue::Bool(second & 0x80 != 0), range);
        cx.add(&FORMAT, StoredValue::Unsigned((second & 0x7F).into()), range);
        cx.u16(&mut input, &SEQUENCE)?;
        cx.u32(&mut input, &TIMESTAMP)?;
        cx.u32(&mut input, &SOURCE)?;
        for _ in 0..first & 0xF {
            cx.u32(&mut input, &CONTRIBUTOR)?;
        }
        if first & 0x10 != 0 {
            cx.u16(&mut input, &EXTENSION_PROFILE)?;
            let words = cx.u16(&mut input, &EXTENSION_LEN)?;
            opaque(cx, &mut input, &EXTENSION, u32::from(words) * 4)?;
        }
        Ok(if input.wire_len() == 0 { Next::Done } else { Next::Opaque(OpaqueReason::Data, input) })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(format) = unsigned(layer.get(&FORMAT)) else { return Ok(()) };
        match format_name(format).filter(|_| format < 96) {
            Some(name) => out.write_str(name)?,
            None => write!(out, "Format {format}")?,
        }
        match unsigned(layer.get(&SEQUENCE)) {
            Some(sequence) => write!(out, ", seq={sequence}"),
            None => Ok(()),
        }
    }
}
