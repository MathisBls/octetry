//! UDP (RFC 768), over IPv4 and IPv6 (RFC 8200 section 8.1).

use crate::checksum::{self, ChecksumStatus};
use crate::stun;
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, ProtocolId, ProtocolSpec, PseudoHeader, Route, Stop,
};
use std::fmt;

const HEADER_LEN: u32 = 8;
const IP_PROTOCOL: u8 = 17;

/// Source port.
pub static SOURCE_PORT: FieldSpec =
    FieldSpec::new("udp.srcport", "Source Port", FieldKind::Port).with_aliases(&["udp.port"]);
/// Destination port.
pub static DESTINATION_PORT: FieldSpec =
    FieldSpec::new("udp.dstport", "Destination Port", FieldKind::Port).with_aliases(&["udp.port"]);
/// Length of header and data.
pub static LENGTH: FieldSpec =
    FieldSpec::new("udp.length", "Length", FieldKind::Unsigned(Base::Dec));
/// Checksum.
pub static CHECKSUM: FieldSpec =
    FieldSpec::new("udp.checksum", "Checksum", FieldKind::Unsigned(Base::Hex));
/// What is known about the checksum.
pub static CHECKSUM_STATUS: FieldSpec =
    FieldSpec::new("udp.checksum.status", "Checksum Status", FieldKind::Unsigned(Base::Dec))
        .with_names(checksum::status_name);

/// Protocol description.
pub static UDP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("udp", "User Datagram Protocol", FieldKind::Protocol),
    short_name: "UDP",
    fields: &[&SOURCE_PORT, &DESTINATION_PORT, &LENGTH, &CHECKSUM, &CHECKSUM_STATUS],
};

/// UDP dissector.
pub struct Udp;

impl Dissector for Udp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&UDP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let datagram = input;
        let available = input.wire_len();
        let src = cx.u16(&mut input, &SOURCE_PORT)?;
        let dst = cx.u16(&mut input, &DESTINATION_PORT)?;
        cx.set_ports(src, dst);
        let length_range = ByteRange::at(input.offset(), 2);
        let declared = u32::from(cx.u16(&mut input, &LENGTH)?);

        let (raw, range) = cx.array(&mut input, &CHECKSUM)?;
        let found = u16::from_be_bytes(raw);
        let status = if found != 0 {
            // The checksum covers the length announced by UDP, not that of the packet.
            let sum = checksum::transport_sum(datagram, IP_PROTOCOL, declared);
            checksum::judge_transport(cx, (found, range), sum.filter(|_| declared >= HEADER_LEN))
        } else {
            if matches!(datagram.pseudo_header(), Some(PseudoHeader::V6 { .. })) {
                // RFC 6935 allows it for tunnels only.
                let text = "no checksum, which IPv6 allows only for tunnels";
                cx.report(DiagnosticKind::Anomaly(text), range);
            }
            ChecksumStatus::NotPresent
        };
        checksum::emit(cx, &CHECKSUM, &CHECKSUM_STATUS, (found, range), status);

        let invalid = DiagnosticKind::LengthOutOfRange {
            what: "datagram length",
            declared,
            min: HEADER_LEN,
            max: available,
        };
        let Some(payload_len) = declared.checked_sub(HEADER_LEN) else {
            return Err(cx.fail(invalid, length_range));
        };
        // The length of a fragmented datagram covers all of its fragments.
        if declared > available && !input.is_fragmented() {
            cx.report(invalid, length_range);
        }
        let payload = input.truncate(payload_len);
        // Calls and games use STUN on any port, and its fixed value leaves no doubt.
        let routes = if stun::is_message(payload) {
            [Route::UdpPort(stun::PORT_NUMBER); 2]
        } else {
            // The well-known port is usually the lower one.
            [Route::UdpPort(src.min(dst)), Route::UdpPort(src.max(dst))]
        };
        Ok(Next::Guess(routes, payload))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        if let (Some(FieldValue::Unsigned(src)), Some(FieldValue::Unsigned(dst))) =
            (layer.get(&SOURCE_PORT), layer.get(&DESTINATION_PORT))
        {
            write!(out, "{src} → {dst}")?;
        }
        Ok(())
    }
}
