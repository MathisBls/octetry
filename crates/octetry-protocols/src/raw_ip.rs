//! Raw IP captures (LINKTYPE_RAW): the packet starts with an IPv4 or IPv6 header.

use octetry_core::{
    ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, Input,
    LayerView, Next, ProtocolId, ProtocolSpec, Route, Stop,
};
use std::fmt;

/// Protocol description. This layer has no bytes of its own.
pub static RAW_IP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("raw", "Raw IP", FieldKind::Protocol),
    short_name: "Raw IP",
    fields: &[],
};

/// Chooses between IPv4 and IPv6 from the version, which is left to them.
pub struct RawIp;

impl Dissector for RawIp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&RAW_IP)
    }

    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let version = match input.captured().first() {
            Some(first) => first >> 4,
            // Says whether the byte was cut or never existed.
            None => {
                let mut probe = input;
                cx.take(&mut probe, 1).map(|_| 0)?
            }
        };
        match version {
            4 => Ok(Next::Protocol(Route::EtherType(0x0800), input)),
            6 => Ok(Next::Protocol(Route::EtherType(0x86DD), input)),
            found => {
                let range = ByteRange::at(input.offset(), 1);
                Err(cx.fail(DiagnosticKind::InvalidVersion { found }, range))
            }
        }
    }

    fn write_info(&self, _: LayerView<'_>, _: &mut dyn fmt::Write) -> fmt::Result {
        Ok(())
    }
}
