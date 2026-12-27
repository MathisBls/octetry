//! VXLAN (RFC 7348 section 5): Ethernet frames in UDP datagrams.

use crate::support::{u24, unsigned};
use octetry_core::{
    Base, DissectionContext, Dissector, FieldKind, FieldSpec, Input, LayerView, Next, ProtocolId,
    ProtocolSpec, Route, Stop, StoredValue,
};
use std::fmt;

/// Flag that announces a valid network number.
const VALID_ID: u8 = 0x08;

/// All flags.
pub static FLAGS: FieldSpec =
    FieldSpec::new("vxlan.flags", "Flags", FieldKind::Unsigned(Base::Hex));
/// The network number is valid.
pub static HAS_ID: FieldSpec = FieldSpec::new("vxlan.flag_i", "Valid Network ID", FieldKind::Bool);
/// Number of the virtual network.
pub static NETWORK: FieldSpec =
    FieldSpec::new("vxlan.vni", "Network Identifier (VNI)", FieldKind::Unsigned(Base::Dec));

/// Protocol description.
pub static VXLAN: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("vxlan", "Virtual eXtensible Local Area Network", FieldKind::Protocol),
    short_name: "VXLAN",
    fields: &[&FLAGS, &HAS_ID, &NETWORK],
};

/// VXLAN dissector.
pub struct Vxlan;

impl Dissector for Vxlan {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&VXLAN)
    }

    fn accepts(&self, input: Input<'_>) -> bool {
        // The RFC requires this flag.
        input.captured().first().is_some_and(|flags| flags & VALID_ID != 0)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let ([flags], range) = cx.array(&mut input, &FLAGS)?;
        cx.group(&FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
            cx.add(&HAS_ID, StoredValue::Bool(flags & VALID_ID != 0), range);
        });
        // Reserved bytes must be ignored.
        cx.take(&mut input, 3)?;
        u24(cx, &mut input, &NETWORK)?;
        cx.take(&mut input, 1)?;
        Ok(if input.wire_len() == 0 {
            Next::Done
        } else {
            Next::Protocol(Route::LinkType(1), input)
        })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        match unsigned(layer.get(&NETWORK)) {
            Some(id) => write!(out, "Network {id}"),
            None => Ok(()),
        }
    }
}
