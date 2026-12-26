//! IP Authentication Header (RFC 4302), over IPv4 and IPv6. The integrity value is
//! shown, never verified: that would take the key.

use crate::ipv4::protocol_name;
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const FIXED_LEN: u32 = 12;

/// Protocol of the payload.
pub static NEXT_HEADER: FieldSpec =
    FieldSpec::new("ah.next_header", "Next Header", DEC).with_names(protocol_name);
/// Header length in bytes: (field value + 2) × 4.
pub static HEADER_LENGTH: FieldSpec = FieldSpec::new("ah.hdr_len", "Header Length", DEC);
/// Security parameters index.
pub static SPI: FieldSpec =
    FieldSpec::new("ah.spi", "Security Parameters Index", FieldKind::Unsigned(Base::Hex));
/// Sequence number.
pub static SEQUENCE: FieldSpec = FieldSpec::new("ah.sequence", "Sequence Number", DEC);
/// Integrity check value, with its padding.
pub static ICV: FieldSpec = FieldSpec::new("ah.icv", "Integrity Check Value", FieldKind::Bytes);

/// Protocol description.
pub static AH: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ah", "Authentication Header", FieldKind::Protocol),
    short_name: "AH",
    fields: &[&NEXT_HEADER, &HEADER_LENGTH, &SPI, &SEQUENCE, &ICV],
};

/// Authentication header dissector.
pub struct Ah;

impl Dissector for Ah {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&AH)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let next = cx.u8(&mut input, &NEXT_HEADER)?;
        let ([words], length_range) = cx.array(&mut input, &HEADER_LENGTH)?;
        let declared = (u32::from(words) + 2) * 4;
        cx.add(&HEADER_LENGTH, StoredValue::Unsigned(declared.into()), length_range);
        // Reserved.
        cx.take(&mut input, 2)?;
        let (raw, range) = cx.array(&mut input, &SPI)?;
        let spi = u32::from_be_bytes(raw);
        cx.add(&SPI, StoredValue::Unsigned(spi.into()), range);
        cx.u32(&mut input, &SEQUENCE)?;
        let Some(icv_len) = declared.checked_sub(FIXED_LEN) else {
            let max = (u32::from(u8::MAX) + 2) * 4;
            let what = "header length";
            let kind = DiagnosticKind::LengthOutOfRange { what, declared, min: FIXED_LEN, max };
            return Err(cx.fail(kind, length_range));
        };
        if icv_len > 0 {
            let (_, range): (_, ByteRange) = cx.take(&mut input, icv_len)?;
            cx.add(&ICV, StoredValue::Bytes(range), range);
        }
        Ok(crate::ipv6::next_header(next, input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        if let Some(FieldValue::Unsigned(spi)) = layer.get(&SPI) {
            write!(out, "SPI 0x{spi:08x}")?;
        }
        if let Some(FieldValue::Unsigned(sequence)) = layer.get(&SEQUENCE) {
            write!(out, " seq={sequence}")?;
        }
        Ok(())
    }
}
