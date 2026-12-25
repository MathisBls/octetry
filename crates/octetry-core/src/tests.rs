use crate::*;
use std::fmt;

// Minimal dissector exercising the contracts; the real one is in octetry-protocols.
static SRC: FieldSpec =
    FieldSpec::new("udp.srcport", "Source Port", FieldKind::Port).with_aliases(&["udp.port"]);
static DST: FieldSpec =
    FieldSpec::new("udp.dstport", "Destination Port", FieldKind::Port).with_aliases(&["udp.port"]);
static LEN: FieldSpec = FieldSpec::new("udp.length", "Length", FieldKind::Unsigned(Base::Dec));
static SUM: FieldSpec = FieldSpec::new("udp.checksum", "Checksum", FieldKind::Unsigned(Base::Hex));
static UDP: ProtocolSpec = ProtocolSpec {
    root: FieldSpec::new("udp", "User Datagram Protocol", FieldKind::Protocol),
    short_name: "UDP",
    fields: &[&SRC, &DST, &LEN, &SUM],
};
struct Udp;
impl Dissector for Udp {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&UDP)
    }
    fn dissect<'a>(
        &self,
        mut input: Input<'a>,
        cx: &mut DissectionContext<'_>,
    ) -> Result<Next<'a>, Stop> {
        let max = input.wire_len();
        let src = cx.u16(&mut input, &SRC)?;
        let dst = cx.u16(&mut input, &DST)?;
        cx.set_ports(src, dst);
        let at = input.range().start();
        let len = u32::from(cx.u16(&mut input, &LEN)?);
        cx.u16(&mut input, &SUM)?;
        if len < 8 || len > max {
            let kind = DiagnosticKind::InvalidLength { declared: len, min: 8, max };
            return Err(cx.fail(kind, ByteRange::at(at, 2)));
        }
        let (lo, hi) = (src.min(dst), src.max(dst));
        Ok(Next::Guess([Route::UdpPort(lo), Route::UdpPort(hi)], input.truncate(len - 8)))
    }
    fn write_info(&self, layer: LayerView<'_>, out: &mut dyn fmt::Write) -> fmt::Result {
        if let (Some(FieldValue::Unsigned(s)), Some(FieldValue::Unsigned(d))) =
            (layer.get(&SRC), layer.get(&DST))
        {
            write!(out, "{s} → {d}")?;
        }
        Ok(())
    }
}
// Chains to itself forever: checks the layer bound.
struct Looping;
impl Dissector for Looping {
    fn protocol(&self) -> ProtocolId {
        ProtocolId::of(&UDP)
    }
    fn dissect<'a>(&self, i: Input<'a>, _: &mut DissectionContext<'_>) -> Result<Next<'a>, Stop> {
        Ok(Next::Protocol(Route::LinkType(9), i))
    }
    fn write_info(&self, _: LayerView<'_>, _: &mut dyn fmt::Write) -> fmt::Result {
        Ok(())
    }
}

fn engine(limits: ResourceLimits) -> Engine {
    let mut b = RegistryBuilder::default();
    b.register(&Udp, &[Route::LinkType(1)]).unwrap();
    b.register(&Looping, &[Route::LinkType(9)]).unwrap();
    assert!(matches!(
        b.register(&Udp, &[Route::LinkType(1)]),
        Err(RegistryError::DuplicateRoute(_))
    ));
    Engine::new(b.build(), limits)
}
fn packet(data: &[u8], original_len: u32, link: u16) -> CapturedPacket<'_> {
    let timestamp = Timestamp { secs: 0, nanos: 0 };
    let link_type = LinkType(link);
    CapturedPacket {
        metadata: PacketMetadata { number: 1, timestamp, original_len, link_type },
        data,
    }
}
// 53122 → 53, length 12, 4 payload bytes, 2 padding bytes.
const OK: [u8; 14] = [0xCF, 0x82, 0, 53, 0, 12, 0, 0, 1, 2, 3, 4, 0, 0];

#[test]
fn valid_packet_ranges_info_and_padding() {
    let e = engine(ResourceLimits::default());
    let mut out = Dissection::default();
    let v = e.dissect(packet(&OK, 14, 1), Detail::Fields, &mut out);
    let layer = v.layers().next().unwrap();
    let mut info = String::new();
    layer.write_info(&mut info).unwrap();
    assert_eq!(info, "53122 → 53");
    assert_eq!((layer.range().start(), layer.range().end()), (0, 8));
    assert_eq!(layer.root().unwrap().children().count(), 4);
    let dst = v.find(&DST).next().unwrap();
    assert_eq!(dst.range().slice(&OK), Some(&[0u8, 53][..]));
    assert_eq!(dst.parent().unwrap().spec().name, "udp");
    let rest = v.dissection().undissected().unwrap();
    assert_eq!((rest.range.start(), rest.range.end()), (8, 12));
    assert_eq!(rest.reason, OpaqueReason::Data);
    assert_eq!(v.dissection().status(), PacketStatus::Complete);
}

#[test]
fn snaplen_and_malformed_are_distinguished_and_partial_results_kept() {
    let e = engine(ResourceLimits::default());
    let mut out = Dissection::default();
    for cut in 0..8usize {
        let v = e.dissect(packet(&OK[..cut], 14, 1), Detail::Fields, &mut out);
        assert_eq!(v.dissection().status(), PacketStatus::Truncated, "cut {cut}");
        let rest = v.dissection().undissected().map(|u| u.range.len());
        assert_eq!(rest, (cut % 2 == 1).then_some(1));
        assert_eq!(v.find(&SRC).any(|f| f.value() == FieldValue::Unsigned(53122)), cut >= 2);
        let v =
            e.dissect(packet(&OK[..cut], u32::try_from(cut).unwrap(), 1), Detail::Fields, &mut out);
        assert_eq!(v.dissection().status(), PacketStatus::Malformed, "cut {cut}");
    }
}

#[test]
fn layers_mode_has_no_tree_but_same_verdict_and_endpoints() {
    let e = engine(ResourceLimits::default());
    let (mut a, mut b) = (Dissection::default(), Dissection::default());
    e.dissect(packet(&OK, 14, 1), Detail::Layers, &mut a);
    e.dissect(packet(&OK, 14, 1), Detail::Fields, &mut b);
    assert!(a.tree().is_empty());
    assert_eq!(a.endpoints(), b.endpoints());
    assert_eq!(a.endpoints().ports, Some((53122, 53)));
    assert_eq!(a.diagnostics(), b.diagnostics());
}

#[test]
fn unsupported_link_type_and_limits() {
    let mut out = Dissection::default();
    let e = engine(ResourceLimits::default());
    e.dissect(packet(&OK, 14, 77), Detail::Fields, &mut out);
    assert_eq!(out.diagnostics()[0].kind, DiagnosticKind::UnsupportedProtocol(Route::LinkType(77)));
    let v = e.dissect(packet(&OK, 14, 9), Detail::Fields, &mut out);
    assert_eq!(v.layers().count(), 32);
    assert_eq!(v.dissection().diagnostics()[0].kind, DiagnosticKind::ResourceLimit);
    let tight = engine(ResourceLimits { max_fields: 2, ..ResourceLimits::default() });
    tight.dissect(packet(&OK, 14, 1), Detail::Fields, &mut out);
    assert_eq!(out.tree().len(), 2);
    assert_eq!(out.diagnostics()[0].kind, DiagnosticKind::ResourceLimit);
}

// The packet buffer is overwritten between dissections while the lifetime-free
// result is reused. Compiling is most of what this test proves.
#[test]
fn result_is_reusable_while_reader_buffer_is_overwritten() {
    fn send<T: Send + Sync + 'static>() {}
    send::<Dissection>();
    send::<Engine>();
    let e = engine(ResourceLimits::default());
    let mut out = Dissection::default();
    let mut buf = OK.to_vec();
    for port in [53u8, 80] {
        buf[3] = port;
        e.dissect(packet(&buf, 14, 1), Detail::Fields, &mut out);
        assert_eq!(out.endpoints().ports, Some((53122, port.into())));
    }
}

#[test]
fn a_datagram_is_whole_only_without_any_missing_byte() {
    let addresses = PseudoHeader::V4 { src: [1; 4].into(), dst: [2; 4].into() };
    let input = Input::new(&OK, 14);
    assert_eq!(input.whole_datagram(), None);
    let input = input.with_pseudo_header(Some(addresses));
    assert_eq!(input.whole_datagram(), Some((addresses, &OK[..])));
    assert_eq!(input.truncate(8).whole_datagram(), Some((addresses, &OK[..8])));
    assert_eq!(input.first_fragment().whole_datagram(), None);
    let cut = Input::new(&OK, 15).with_pseudo_header(Some(addresses));
    assert_eq!(cut.whole_datagram(), None);
    // The missing byte does not belong to the datagram.
    assert!(cut.truncate(14).whole_datagram().is_some());
}

#[test]
fn length_diagnostics_name_the_length() {
    let text = |declared, min, max| {
        DiagnosticKind::LengthOutOfRange { what: "total length", declared, min, max }.to_string()
    };
    assert_eq!(text(16, 20, 60), "total length is 16 bytes, expected at least 20");
    assert_eq!(text(255, 20, 60), "total length is 255 bytes, only 60 available");
    assert_eq!(text(3, 4, 4), "total length is 3 bytes, expected 4");
}
