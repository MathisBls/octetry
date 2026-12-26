//! BSD loopback captures: a 4-byte address family, then the packet.

use octetry_core::{
    Base, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

/// Address family.
pub static FAMILY: FieldSpec =
    FieldSpec::new("null.family", "Address Family", FieldKind::Unsigned(Base::Dec))
        .with_names(family_name);

/// Protocol description.
pub static LOOPBACK: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("null", "Loopback", FieldKind::Protocol),
    short_name: "Loopback",
    fields: &[&FAMILY],
};

/// The value of AF_INET6 depends on the BSD variant that made the capture.
fn family_name(value: u64) -> Option<&'static str> {
    Some(match value {
        2 => "IPv4",
        7 => "OSI",
        23 => "IPX",
        24 | 28 | 30 => "IPv6",
        _ => return None,
    })
}

/// Loopback dissector.
pub struct Loopback {
    network_order: bool,
}

/// LINKTYPE_NULL: the family is in the byte order of the capturing machine.
pub static NULL: Loopback = Loopback { network_order: false };
/// LINKTYPE_LOOP: the family is in network byte order.
pub static LOOP: Loopback = Loopback { network_order: true };

impl Dissector for Loopback {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&LOOPBACK)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let (raw, range) = cx.array(&mut input, &FAMILY)?;
        let little = u32::from_le_bytes(raw);
        // Families are small numbers, so the wrong byte order gives a huge one.
        let is_little = !self.network_order && little <= u16::MAX.into();
        let family = if is_little { little } else { u32::from_be_bytes(raw) };
        cx.add(&FAMILY, StoredValue::Unsigned(family.into()), range);
        Ok(match family {
            2 => Next::Protocol(Route::EtherType(0x0800), input),
            24 | 28 | 30 => Next::Protocol(Route::EtherType(0x86DD), input),
            _ => {
                cx.report(DiagnosticKind::Anomaly("unsupported address family"), range);
                Next::Opaque(OpaqueReason::Unsupported, input)
            }
        })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        match layer.get(&FAMILY) {
            Some(FieldValue::Unsigned(family)) => match family_name(family) {
                Some(name) => out.write_str(name),
                None => write!(out, "Address family {family}"),
            },
            _ => Ok(()),
        }
    }
}
