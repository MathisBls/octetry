//! Start of the packet that caused an ICMP error, quoted in the error message.
//!
//! It is decoded inside the ICMP layer rather than as further layers: the endpoints
//! and the protocol of the packet stay those of the message itself, and a quote cut
//! short, which is the normal case, is not a malformed packet.

use crate::{ipv4::protocol_name, options::read};
use octetry_core::{ByteRange, DissectionContext, FieldSpec, FieldValue, LayerView, StoredValue};
use std::{
    fmt,
    net::{IpAddr, SocketAddr},
};

/// Fields of a quoted packet.
#[derive(Debug)]
pub struct QuotedFields {
    /// The quoted bytes.
    pub packet: FieldSpec,
    /// Protocol number.
    pub protocol: FieldSpec,
    /// Source address.
    pub source: FieldSpec,
    /// Destination address.
    pub destination: FieldSpec,
    /// Source port, for TCP and UDP.
    pub source_port: FieldSpec,
    /// Destination port, for TCP and UDP.
    pub destination_port: FieldSpec,
}

/// Declares the fields with a name prefix and the kind of the addresses.
macro_rules! quoted_fields {
    ($prefix:literal, $address:expr) => {
        $crate::quoted::QuotedFields {
            packet: FieldSpec::new(concat!($prefix, ".orig"), "Original Packet", FieldKind::Bytes),
            protocol: FieldSpec::new(
                concat!($prefix, ".orig.proto"),
                "Original Protocol",
                FieldKind::Unsigned(Base::Dec),
            )
            .with_names($crate::ipv4::protocol_name),
            source: FieldSpec::new(concat!($prefix, ".orig.src"), "Original Source", $address),
            destination: FieldSpec::new(
                concat!($prefix, ".orig.dst"),
                "Original Destination",
                $address,
            ),
            source_port: FieldSpec::new(
                concat!($prefix, ".orig.srcport"),
                "Original Source Port",
                FieldKind::Port,
            ),
            destination_port: FieldSpec::new(
                concat!($prefix, ".orig.dstport"),
                "Original Destination Port",
                FieldKind::Port,
            ),
        }
    };
}
pub(crate) use quoted_fields;

/// Emits what can be read of the packet quoted in `data`, located at `offset`.
pub(crate) fn emit(
    cx: &mut DissectionContext<'_>,
    fields: &'static QuotedFields,
    data: &[u8],
    offset: u32,
) {
    if data.is_empty() {
        return;
    }
    let range = ByteRange::at(offset, u32::try_from(data.len()).unwrap_or(u32::MAX));
    cx.group(&fields.packet, StoredValue::Bytes(range), range, |cx| {
        let is_ipv4 = data.first().is_some_and(|first| first >> 4 == 4);
        let is_ipv6 = data.first().is_some_and(|first| first >> 4 == 6);
        if is_ipv4 && fields.source.kind == octetry_core::FieldKind::Ipv4 {
            emit_ipv4(cx, fields, data, offset);
        } else if is_ipv6 && fields.source.kind == octetry_core::FieldKind::Ipv6 {
            emit_ipv6(cx, fields, data, offset);
        }
    });
}

fn emit_ipv4(cx: &mut DissectionContext<'_>, f: &'static QuotedFields, data: &[u8], base: u32) {
    let at = |offset, len| ByteRange::at(base.saturating_add(offset), len);
    let Some([protocol]) = read(data, 9) else { return };
    cx.add(&f.protocol, StoredValue::Unsigned(protocol.into()), at(9, 1));
    let Some(address) = read::<4>(data, 12) else { return };
    cx.add(&f.source, StoredValue::Ipv4(address.into()), at(12, 4));
    let Some(address) = read::<4>(data, 16) else { return };
    cx.add(&f.destination, StoredValue::Ipv4(address.into()), at(16, 4));
    let header_len = data.first().map_or(0, |first| (first & 0x0F) * 4);
    let is_first_fragment = read(data, 6).is_some_and(|raw| u16::from_be_bytes(raw) & 0x1FFF == 0);
    if header_len >= 20 && is_first_fragment {
        emit_ports(cx, f, protocol, (data, base), header_len);
    }
}

fn emit_ipv6(cx: &mut DissectionContext<'_>, f: &'static QuotedFields, data: &[u8], base: u32) {
    let at = |offset, len| ByteRange::at(base.saturating_add(offset), len);
    let Some([protocol]) = read(data, 6) else { return };
    cx.add(&f.protocol, StoredValue::Unsigned(protocol.into()), at(6, 1));
    let Some(address) = read::<16>(data, 8) else { return };
    cx.add(&f.source, StoredValue::Ipv6(address.into()), at(8, 16));
    let Some(address) = read::<16>(data, 24) else { return };
    cx.add(&f.destination, StoredValue::Ipv6(address.into()), at(24, 16));
    emit_ports(cx, f, protocol, (data, base), 40);
}

/// TCP and UDP both start with their ports.
fn emit_ports(
    cx: &mut DissectionContext<'_>,
    fields: &'static QuotedFields,
    protocol: u8,
    (data, base): (&[u8], u32),
    header_len: u8,
) {
    if !matches!(protocol, 6 | 17) {
        return;
    }
    let start = base.saturating_add(header_len.into());
    let Some([a, b, c, d]) = read(data, header_len.into()) else { return };
    let port = |raw| StoredValue::Unsigned(u16::from_be_bytes(raw).into());
    cx.add(&fields.source_port, port([a, b]), ByteRange::at(start, 2));
    cx.add(&fields.destination_port, port([c, d]), ByteRange::at(start.saturating_add(2), 2));
}

/// Writes ` for UDP 10.0.0.1:4000 → 10.0.0.2:53`, or nothing without addresses.
pub(crate) fn write_info(
    layer: LayerView<'_>,
    fields: &'static QuotedFields,
    out: &mut dyn fmt::Write,
) -> fmt::Result {
    let address = |field| match layer.get(field) {
        Some(FieldValue::Ipv4(address)) => Some(IpAddr::V4(address)),
        Some(FieldValue::Ipv6(address)) => Some(IpAddr::V6(address)),
        _ => None,
    };
    let port = |field| match layer.get(field) {
        Some(FieldValue::Unsigned(port)) => u16::try_from(port).ok(),
        _ => None,
    };
    let (Some(src), Some(dst)) = (address(&fields.source), address(&fields.destination)) else {
        return Ok(());
    };
    out.write_str(" for ")?;
    if let Some(FieldValue::Unsigned(protocol)) = layer.get(&fields.protocol) {
        match protocol_name(protocol) {
            Some(name) => write!(out, "{name} ")?,
            None => write!(out, "IP protocol {protocol} ")?,
        }
    }
    match (port(&fields.source_port), port(&fields.destination_port)) {
        (Some(from), Some(to)) => {
            write!(out, "{} → {}", SocketAddr::new(src, from), SocketAddr::new(dst, to))
        }
        _ => write!(out, "{src} → {dst}"),
    }
}
