//! Spanning tree messages between switches (IEEE 802.1D sections 9.3 and 17.21).

use crate::support::unsigned;
use octetry_core::{
    Base, ByteRange, DissectionContext, Dissector, FieldKind, FieldSpec, FieldValue, Input,
    LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const CONFIGURATION: u8 = 0x00;
const RAPID: u8 = 0x02;

/// Version.
pub static VERSION: FieldSpec =
    FieldSpec::new("stp.version", "Version", DEC).with_names(version_name);
/// Message type.
pub static TYPE: FieldSpec = FieldSpec::new("stp.type", "Type", HEX).with_names(type_name);
/// All flags.
pub static FLAGS: FieldSpec = FieldSpec::new("stp.flags", "Flags", HEX);
/// The network has just changed.
pub static TOPOLOGY_CHANGE: FieldSpec =
    FieldSpec::new("stp.flags.tc", "Topology Change", FieldKind::Bool);
/// Priority of the central switch.
pub static ROOT_PRIORITY: FieldSpec = FieldSpec::new("stp.root.prio", "Root Priority", DEC);
/// Address of the central switch.
pub static ROOT: FieldSpec = FieldSpec::new("stp.root.hw", "Root Bridge", FieldKind::Mac);
/// Distance to it.
pub static ROOT_COST: FieldSpec = FieldSpec::new("stp.root.cost", "Root Path Cost", DEC);
/// Priority of the sender.
pub static BRIDGE_PRIORITY: FieldSpec = FieldSpec::new("stp.bridge.prio", "Bridge Priority", DEC);
/// Address of the sender.
pub static BRIDGE: FieldSpec = FieldSpec::new("stp.bridge.hw", "Bridge", FieldKind::Mac);
/// Port of the sender.
pub static PORT: FieldSpec = FieldSpec::new("stp.port", "Port Identifier", HEX);
/// Age of the information.
pub static AGE: FieldSpec = FieldSpec::new("stp.msg_age", "Message Age (milliseconds)", DEC);
/// Age at which it is forgotten.
pub static MAX_AGE: FieldSpec = FieldSpec::new("stp.max_age", "Maximum Age (milliseconds)", DEC);
/// Time between two messages.
pub static HELLO: FieldSpec = FieldSpec::new("stp.hello", "Hello Time (milliseconds)", DEC);
/// Wait before using a port.
pub static DELAY: FieldSpec = FieldSpec::new("stp.forward", "Forward Delay (milliseconds)", DEC);

/// Protocol description.
pub static STP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("stp", "Spanning Tree Protocol", FieldKind::Protocol),
    short_name: "STP",
    fields: &[
        &VERSION,
        &TYPE,
        &FLAGS,
        &TOPOLOGY_CHANGE,
        &ROOT_PRIORITY,
        &ROOT,
        &ROOT_COST,
        &BRIDGE_PRIORITY,
        &BRIDGE,
        &PORT,
        &AGE,
        &MAX_AGE,
        &HELLO,
        &DELAY,
    ],
};

fn version_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Spanning Tree",
        2 => "Rapid Spanning Tree",
        3 => "Multiple Spanning Tree",
        _ => return None,
    })
}

fn type_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x00 => "Configuration",
        0x02 => "Rapid configuration",
        0x80 => "Topology change",
        _ => return None,
    })
}

/// Spanning tree dissector.
pub struct Stp;

impl Dissector for Stp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&STP)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let (protocol, _) = cx.array::<2>(&mut input, &VERSION)?;
        if protocol != [0, 0] {
            return Ok(Next::Opaque(OpaqueReason::Unsupported, input));
        }
        cx.u8(&mut input, &VERSION)?;
        let kind = cx.u8(&mut input, &TYPE)?;
        if matches!(kind, CONFIGURATION | RAPID) {
            let ([flags], range) = cx.array(&mut input, &FLAGS)?;
            cx.group(&FLAGS, StoredValue::Unsigned(flags.into()), range, |cx| {
                cx.add(&TOPOLOGY_CHANGE, StoredValue::Bool(flags & 1 != 0), range);
            });
            bridge(cx, &mut input, &ROOT_PRIORITY, &ROOT)?;
            cx.u32(&mut input, &ROOT_COST)?;
            bridge(cx, &mut input, &BRIDGE_PRIORITY, &BRIDGE)?;
            cx.u16(&mut input, &PORT)?;
            for field in [&AGE, &MAX_AGE, &HELLO, &DELAY] {
                let (raw, range) = cx.array(&mut input, field)?;
                // In 256ths of a second.
                let milliseconds = u64::from(u16::from_be_bytes(raw)) * 1000 / 256;
                cx.add(field, StoredValue::Unsigned(milliseconds), range);
            }
        }
        // Rapid and multiple spanning tree add data that is not decoded.
        Ok(if input.wire_len() == 0 { Next::Done } else { Next::Opaque(OpaqueReason::Data, input) })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(kind) = unsigned(layer.get(&TYPE)) else { return Ok(()) };
        match type_name(kind) {
            Some(name) => out.write_str(name)?,
            None => write!(out, "Type 0x{kind:02x}")?,
        }
        match layer.get(&ROOT) {
            Some(FieldValue::Mac(root)) => {
                write!(out, ", root {}", octetry_core::Address::Mac(root))
            }
            _ => Ok(()),
        }
    }
}

/// Priority and address of a switch.
fn bridge(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    priority: &'static FieldSpec,
    address: &'static FieldSpec,
) -> Result<(), Stop> {
    cx.u16(input, priority)?;
    let (raw, range): (_, ByteRange) = cx.array::<6>(input, address)?;
    cx.add(address, StoredValue::Mac(raw), range);
    Ok(())
}
