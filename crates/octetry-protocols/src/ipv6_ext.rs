//! IPv6 extension headers (RFC 8200 section 4): hop-by-hop options, destination
//! options, routing and fragment. Each is a layer, so the layer limit bounds them.

use crate::{
    ipv4::protocol_name,
    ipv6::{next_header, write_next_header},
    options::{Format, Options, RawOption},
};
use octetry_core::{
    Base, ByteRange, DiagnosticKind, DissectionContext, Dissector, FieldKind, FieldSpec,
    FieldValue, Input, LayerView, Next, OpaqueReason, ProtocolId, ProtocolSpec, Stop, StoredValue,
};
use std::fmt;

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
const HEX: FieldKind = FieldKind::Unsigned(Base::Hex);
const HOME_ADDRESS: u8 = 201;

/// Fields of a header made of options.
#[derive(Debug)]
pub struct OptionsFields {
    /// Protocol of the next header.
    pub next_header: FieldSpec,
    /// Header length in bytes: (field value + 1) × 8.
    pub length: FieldSpec,
    /// One option; the value is its type.
    pub option: FieldSpec,
    /// Length of the data of an option.
    pub option_length: FieldSpec,
    /// Data of an option.
    pub option_data: FieldSpec,
}

/// Fields of the hop-by-hop options.
pub static HOP_BY_HOP_FIELDS: OptionsFields = OptionsFields {
    next_header: FieldSpec::new("ipv6.hopopts.nxt", "Next Header", DEC).with_names(protocol_name),
    length: FieldSpec::new("ipv6.hopopts.len_oct", "Header Length", DEC),
    option: FieldSpec::new("ipv6.hopopts.opt.type", "Option", HEX).with_names(option_name),
    option_length: FieldSpec::new("ipv6.hopopts.opt.length", "Data Length", DEC),
    option_data: FieldSpec::new("ipv6.hopopts.opt.data", "Data", FieldKind::Bytes),
};
/// Fields of the destination options.
pub static DESTINATION_FIELDS: OptionsFields = OptionsFields {
    next_header: FieldSpec::new("ipv6.dstopts.nxt", "Next Header", DEC).with_names(protocol_name),
    length: FieldSpec::new("ipv6.dstopts.len_oct", "Header Length", DEC),
    option: FieldSpec::new("ipv6.dstopts.opt.type", "Option", HEX).with_names(option_name),
    option_length: FieldSpec::new("ipv6.dstopts.opt.length", "Data Length", DEC),
    option_data: FieldSpec::new("ipv6.dstopts.opt.data", "Data", FieldKind::Bytes),
};

/// Protocol description of the hop-by-hop options.
pub static HOP_BY_HOP_OPTIONS: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ipv6.hopopts", "IPv6 Hop-by-Hop Options", FieldKind::Protocol),
    short_name: "IPv6",
    fields: &[
        &HOP_BY_HOP_FIELDS.next_header,
        &HOP_BY_HOP_FIELDS.length,
        &HOP_BY_HOP_FIELDS.option,
        &HOP_BY_HOP_FIELDS.option_length,
        &HOP_BY_HOP_FIELDS.option_data,
    ],
};
/// Protocol description of the destination options.
pub static DESTINATION_OPTIONS: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ipv6.dstopts", "IPv6 Destination Options", FieldKind::Protocol),
    short_name: "IPv6",
    fields: &[
        &DESTINATION_FIELDS.next_header,
        &DESTINATION_FIELDS.length,
        &DESTINATION_FIELDS.option,
        &DESTINATION_FIELDS.option_length,
        &DESTINATION_FIELDS.option_data,
    ],
};

/// The two high bits, part of the type, say what to do with an unknown option.
fn option_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0x00 => "Pad1",
        0x01 => "PadN",
        0x04 => "Tunnel encapsulation limit",
        0x05 => "Router alert",
        0x07 => "CALIPSO",
        0x26 => "Quick-Start",
        0x63 => "RPL",
        0xC2 => "Jumbo payload",
        0xC9 => "Home address",
        _ => return None,
    })
}

/// Dissector of both headers made of options.
pub struct OptionsHeader {
    spec: &'static ProtocolSpec,
    fields: &'static OptionsFields,
}

/// Hop-by-hop options dissector.
pub static HOP_BY_HOP: OptionsHeader =
    OptionsHeader { spec: &HOP_BY_HOP_OPTIONS, fields: &HOP_BY_HOP_FIELDS };
/// Destination options dissector.
pub static DESTINATION: OptionsHeader =
    OptionsHeader { spec: &DESTINATION_OPTIONS, fields: &DESTINATION_FIELDS };

impl Dissector for OptionsHeader {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(self.spec)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let next = cx.u8(&mut input, &self.fields.next_header)?;
        let total = length(cx, &mut input, &self.fields.length)?;
        let (bytes, range) = cx.take(&mut input, total - 2)?;
        let mut options = Options::new(bytes, range, Format::Data);
        while let Some(option) = options.next(cx) {
            self.emit_option(cx, &option);
            if option.kind == HOME_ADDRESS {
                // Checksums cover the home address, not the source of the header
                // (RFC 6275 section 11.3.1).
                input = input.with_pseudo_header(None);
            }
        }
        Ok(next_header(next, input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        match layer.get(&self.fields.next_header) {
            Some(FieldValue::Unsigned(next)) => write_next_header(next, out),
            _ => Ok(()),
        }
    }
}

impl OptionsHeader {
    fn emit_option(&self, cx: &mut DissectionContext<'_>, option: &RawOption<'_>) {
        let kind = StoredValue::Unsigned(option.kind.into());
        cx.group(&self.fields.option, kind, option.range, |cx| {
            let Some((_, at)) = option.length_field() else { return };
            let range = option.data_range();
            cx.add(&self.fields.option_length, StoredValue::Unsigned(range.len().into()), at);
            if !range.is_empty() {
                cx.add(&self.fields.option_data, StoredValue::Bytes(range), range);
            }
        });
    }
}

/// Reads the length of a header, in units of 8 bytes that do not count the first 8.
/// The result, in bytes, is at least 8.
fn length(
    cx: &mut DissectionContext<'_>,
    input: &mut Input<'_>,
    field: &'static FieldSpec,
) -> Result<u32, Stop> {
    let ([units], range) = cx.array(input, field)?;
    let total = (u32::from(units) + 1) * 8;
    cx.add(field, StoredValue::Unsigned(total.into()), range);
    Ok(total)
}

/// Protocol of the header following a routing header.
pub static ROUTING_NEXT_HEADER: FieldSpec =
    FieldSpec::new("ipv6.routing.nxt", "Next Header", DEC).with_names(protocol_name);
/// Length of the routing header in bytes.
pub static ROUTING_LENGTH: FieldSpec = FieldSpec::new("ipv6.routing.len_oct", "Header Length", DEC);
/// Routing type.
pub static ROUTING_TYPE: FieldSpec =
    FieldSpec::new("ipv6.routing.type", "Routing Type", DEC).with_names(routing_name);
/// Nodes still to be visited before the final destination.
pub static SEGMENTS_LEFT: FieldSpec = FieldSpec::new("ipv6.routing.segleft", "Segments Left", DEC);
/// Address to visit. Segment routing lists them from last to first.
pub static ROUTING_ADDRESS: FieldSpec =
    FieldSpec::new("ipv6.routing.addr", "Address", FieldKind::Ipv6);
/// Type-specific data.
pub static ROUTING_DATA: FieldSpec =
    FieldSpec::new("ipv6.routing.data", "Type-Specific Data", FieldKind::Bytes);

/// Protocol description of the routing header.
pub static ROUTING: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ipv6.routing", "IPv6 Routing Header", FieldKind::Protocol),
    short_name: "IPv6",
    fields: &[
        &ROUTING_NEXT_HEADER,
        &ROUTING_LENGTH,
        &ROUTING_TYPE,
        &SEGMENTS_LEFT,
        &ROUTING_ADDRESS,
        &ROUTING_DATA,
    ],
};

fn routing_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Source route (deprecated)",
        2 => "Mobile IPv6",
        3 => "RPL source route",
        4 => "Segment routing",
        _ => return None,
    })
}

/// Routing header dissector.
pub struct Routing;

impl Dissector for Routing {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&ROUTING)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let next = cx.u8(&mut input, &ROUTING_NEXT_HEADER)?;
        let total = length(cx, &mut input, &ROUTING_LENGTH)?;
        let type_range = ByteRange::at(input.offset(), 1);
        let kind = cx.u8(&mut input, &ROUTING_TYPE)?;
        let segments_left = cx.u8(&mut input, &SEGMENTS_LEFT)?;
        if kind == 0 {
            // RFC 5095: nodes must not process it.
            let text = "routing header type 0 is deprecated";
            cx.report(DiagnosticKind::Anomaly(text), type_range);
        }
        let (bytes, range) = cx.take(&mut input, total - 4)?;
        let data = StoredValue::Bytes(range);
        cx.group(&ROUTING_DATA, data, range, |cx| {
            // Four bytes, reserved or specific to the type, come before the addresses.
            let addresses = bytes.get(4..).unwrap_or_default().as_chunks::<16>().0;
            let count = match kind {
                0 | 2 => addresses.len(),
                // The first byte is the index of the last entry (RFC 8754).
                4 => bytes.first().map_or(0, |&last| usize::from(last) + 1),
                _ => 0,
            };
            let starts = (range.start().saturating_add(4)..).step_by(16);
            for (address, start) in addresses.iter().take(count).zip(starts) {
                let value = StoredValue::Ipv6((*address).into());
                cx.add(&ROUTING_ADDRESS, value, ByteRange::at(start, 16));
            }
        });
        if segments_left > 0 {
            // Checksums cover the final destination, not that of the IPv6 header.
            input = input.with_pseudo_header(None);
        }
        Ok(next_header(next, input))
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        match layer.get(&ROUTING_NEXT_HEADER) {
            Some(FieldValue::Unsigned(next)) => write_next_header(next, out),
            _ => Ok(()),
        }
    }
}

/// Protocol of the fragmented data.
pub static FRAGMENT_NEXT_HEADER: FieldSpec =
    FieldSpec::new("ipv6.fraghdr.nxt", "Next Header", DEC).with_names(protocol_name);
/// Fragment offset in bytes (field value × 8).
pub static FRAGMENT_OFFSET: FieldSpec =
    FieldSpec::new("ipv6.fraghdr.offset", "Fragment Offset", DEC);
/// More fragments.
pub static FRAGMENT_MORE: FieldSpec =
    FieldSpec::new("ipv6.fraghdr.more", "More Fragments", FieldKind::Bool);
/// Identification, shared by the fragments of a packet.
pub static FRAGMENT_ID: FieldSpec = FieldSpec::new("ipv6.fraghdr.ident", "Identification", HEX);

/// Protocol description of the fragment header.
pub static FRAGMENT: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("ipv6.fraghdr", "IPv6 Fragment Header", FieldKind::Protocol),
    short_name: "IPv6",
    fields: &[&FRAGMENT_NEXT_HEADER, &FRAGMENT_OFFSET, &FRAGMENT_MORE, &FRAGMENT_ID],
};

/// Fragment header dissector.
pub struct Fragment;

impl Dissector for Fragment {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&FRAGMENT)
    }

    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let next = cx.u8(&mut input, &FRAGMENT_NEXT_HEADER)?;
        // Reserved.
        cx.take(&mut input, 1)?;
        let (raw, range) = cx.array(&mut input, &FRAGMENT_OFFSET)?;
        let word = u16::from_be_bytes(raw);
        // The offset is in units of 8 bytes and starts at bit 3: masking is enough.
        let offset = word & 0xFFF8;
        let more = word & 1 != 0;
        cx.add(&FRAGMENT_OFFSET, StoredValue::Unsigned(offset.into()), range);
        let last_byte = ByteRange::at(range.start().saturating_add(1), 1);
        cx.add(&FRAGMENT_MORE, StoredValue::Bool(more), last_byte);
        cx.u32(&mut input, &FRAGMENT_ID)?;
        Ok(if offset > 0 {
            Next::Opaque(OpaqueReason::Fragment, input)
        } else if more {
            next_header(next, input.first_fragment())
        } else {
            // An atomic fragment is a whole packet (RFC 6946).
            next_header(next, input)
        })
    }

    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        let Some(FieldValue::Unsigned(next)) = layer.get(&FRAGMENT_NEXT_HEADER) else {
            return Ok(());
        };
        write_next_header(next, out)?;
        if let (Some(FieldValue::Unsigned(offset)), Some(FieldValue::Unsigned(id))) =
            (layer.get(&FRAGMENT_OFFSET), layer.get(&FRAGMENT_ID))
        {
            write!(out, " fragment, offset {offset}, id 0x{id:08x}")?;
        }
        Ok(())
    }
}
