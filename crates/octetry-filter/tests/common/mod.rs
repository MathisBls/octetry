//! Fake protocol with one field of every type, so that the tests do not depend on what
//! real protocols happen to declare.

use octetry_core::{
    Base, ByteRange, CapturedPacket, Detail, Dissection, DissectionContext, Dissector,
    DissectorRegistry, Engine, FieldKind, FieldSpec, Input, LayerView, LinkType, Next,
    PacketMetadata, ProtocolId, ProtocolSpec, RegistryBuilder, ResourceLimits, Route, Stop,
    StoredValue as V, Timestamp,
};
use octetry_filter::Filter;
use std::{fmt, net::Ipv6Addr};

/// Link type of the fake protocol.
pub const ALL_LINK: u16 = 1000;
/// Text, text that is not UTF-8, then four bytes.
pub const ALL_DATA: &[u8] = b"WWW.Example.com\xff\xfe\x02\x04\x05\xb4";

fn level(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "None",
        1 | 2 | 7 => "Shared",
        3 => "High priority",
        0xFFFF => "Last",
        _ => return None,
    })
}

const DEC: FieldKind = FieldKind::Unsigned(Base::Dec);
static FLAG: FieldSpec = FieldSpec::new("all.flag", "Flag", FieldKind::Bool);
static OFF: FieldSpec = FieldSpec::new("all.off", "Off", FieldKind::Bool);
static NUMBER: FieldSpec = FieldSpec::new("all.number", "Number", DEC);
static LEVEL: FieldSpec = FieldSpec::new("all.level", "Level", DEC).with_names(level);
static SIGNED: FieldSpec = FieldSpec::new("all.signed", "Signed", FieldKind::Signed);
static PORT: FieldSpec = FieldSpec::new("all.port", "Port", FieldKind::Port);
static MAC: FieldSpec = FieldSpec::new("all.mac", "Address", FieldKind::Mac);
static V4: FieldSpec =
    FieldSpec::new("all.v4", "IPv4 Address", FieldKind::Ipv4).with_aliases(&["all.addr"]);
static V6: FieldSpec =
    FieldSpec::new("all.v6", "IPv6 Address", FieldKind::Ipv6).with_aliases(&["all.addr"]);
static TIME: FieldSpec = FieldSpec::new("all.time", "Time", FieldKind::Timestamp);
static BEFORE: FieldSpec = FieldSpec::new("all.before", "Before 1970", FieldKind::Timestamp);
static BYTES: FieldSpec = FieldSpec::new("all.bytes", "Bytes", FieldKind::Bytes);
static TEXT: FieldSpec = FieldSpec::new("all.text", "Text", FieldKind::Text);
static RAW: FieldSpec = FieldSpec::new("all.raw", "Invalid Text", FieldKind::Text);
static GROUP: FieldSpec = FieldSpec::new("all.group", "Group", FieldKind::Group);
static INNER: FieldSpec = FieldSpec::new("all.group.inner", "Inner", DEC);
static LOST: FieldSpec = FieldSpec::new("all.lost", "Lost", DEC);
static NEVER: FieldSpec = FieldSpec::new("all.never", "Never", DEC);
static ALL: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("all", "Every Type", FieldKind::Protocol),
    short_name: "ALL",
    fields: &[
        &FLAG, &OFF, &NUMBER, &LEVEL, &SIGNED, &PORT, &MAC, &V4, &V6, &TIME, &BEFORE, &BYTES,
        &TEXT, &RAW, &GROUP, &INNER, &LOST, &NEVER,
    ],
};

struct All;
impl Dissector for All {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&ALL)
    }
    fn dissect<'a>(
        &self,
        input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let at = input.range();
        let before = Timestamp { secs: -2, nanos: 500_000_000 };
        for (spec, value) in [
            (&FLAG, V::Bool(true)),
            (&OFF, V::Bool(false)),
            (&NUMBER, V::Unsigned(64)),
            (&LEVEL, V::Unsigned(2)),
            (&SIGNED, V::Signed(-5)),
            (&PORT, V::Unsigned(8080)),
            (&MAC, V::Mac([2, 0, 0, 0, 0, 0xAB])),
            (&V4, V::Ipv4([192, 168, 1, 10].into())),
            (&V6, V::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            (&TIME, V::Timestamp(Timestamp { secs: 1_700_000_000, nanos: 250_000_000 })),
            (&BEFORE, V::Timestamp(before)),
            (&BYTES, V::Bytes(ByteRange::at(17, 4))),
            (&TEXT, V::Text(ByteRange::at(0, 15))),
            (&RAW, V::Text(ByteRange::at(15, 2))),
            (&LOST, V::Unavailable),
        ] {
            cx.add(spec, value, at);
        }
        cx.group(&GROUP, V::None, at, |cx| {
            // Several occurrences.
            cx.add(&INNER, V::Unsigned(10), at);
            cx.add(&INNER, V::Unsigned(20), at);
            cx.add(&INNER, V::Unavailable, at);
        });
        Ok(Next::Done)
    }
    fn write_info(&self, _: LayerView<'_>, _: &mut dyn fmt::Write) -> fmt::Result {
        Ok(())
    }
}

/// Real protocols, plus the fake one.
pub fn registry() -> DissectorRegistry {
    let mut builder = RegistryBuilder::default();
    octetry_protocols::register_all(&mut builder).unwrap();
    builder.register(&All, &[Route::LinkType(ALL_LINK)]).unwrap();
    builder.build()
}

pub fn engine() -> Engine {
    Engine::new(registry(), ResourceLimits::default())
}

/// Packet number 7 on `link`, `lost` bytes longer on the wire.
pub fn packet(data: &[u8], link: u16, lost: u32) -> CapturedPacket<'_> {
    let metadata = PacketMetadata {
        number: 7,
        timestamp: Timestamp { secs: 0, nanos: 0 },
        original_len: u32::try_from(data.len()).unwrap() + lost,
        link_type: LinkType(link),
    };
    CapturedPacket { metadata, data }
}

/// Compiles `source` and evaluates it at the level the filter asks for. The other level
/// must agree when it is sufficient.
pub fn run(engine: &Engine, source: &str, packet: CapturedPacket<'_>) -> bool {
    let filter = Filter::compile(source, engine.registry())
        .unwrap_or_else(|e| panic!("{}", e.render(source)));
    let mut out = Dissection::default();
    let result = filter.matches(&packet, engine.dissect(packet, filter.detail(), &mut out));
    let full = filter.matches(&packet, engine.dissect(packet, Detail::Fields, &mut out));
    assert_eq!(result, full, "{source}: the levels disagree");
    result
}
