use octetry_core::{
    ByteRange, CapturedPacket, Detail, Dissection, Engine, FieldValue, LinkType, PacketMetadata,
    ResourceLimits, Timestamp,
};

/// Wraps bytes as a packet.
pub fn packet(data: &[u8], original_len: u32, link_type: u16) -> CapturedPacket<'_> {
    let metadata = PacketMetadata {
        number: 1,
        timestamp: Timestamp { secs: 0, nanos: 0 },
        original_len,
        link_type: LinkType(link_type),
    };
    CapturedPacket { metadata, data }
}

/// Dissects `packet` and panics if a property that must hold for any input does not.
/// Shared by the property tests and the fuzz targets.
pub fn check(engine: &Engine, limits: ResourceLimits, packet: CapturedPacket<'_>) {
    let mut out = Dissection::default();
    let view = engine.dissect(packet, Detail::Fields, &mut out);
    let len = packet.data.len();
    let inside = |r: ByteRange| usize::try_from(r.end()).is_ok_and(|end| end <= len);

    let mut fields = Vec::new();
    for layer in view.layers() {
        assert!(inside(layer.range()), "layer outside the packet");
        let mut info = String::new();
        layer.write_info(&mut info).expect("summary failed");
        let Some(root) = layer.root() else { continue };
        let known = layer.protocol().spec().fields;
        fields.push(format!("{:?}", root.range()));
        for field in root.descendants() {
            let (range, spec) = (field.range(), field.spec());
            assert!(inside(range), "{} outside the packet", spec.name);
            let parent = field.parent().expect("descendant without parent");
            let within =
                range.start() >= parent.range().start() && range.end() <= parent.range().end();
            assert!(within, "{} outside its parent", spec.name);
            assert!(known.iter().any(|f| std::ptr::eq(*f, spec)), "{} undeclared", spec.name);
            if let FieldValue::Bytes(bytes) = field.value() {
                assert_eq!(Some(bytes), range.slice(packet.data));
            }
            fields.push(format!("{} {range:?} {:?}", spec.name, field.value()));
        }
        assert!(root.children().count() <= root.descendants().count());
    }
    let result = view.dissection();
    assert!(result.undissected().is_none_or(|u| inside(u.range)), "payload outside the packet");
    for diagnostic in result.diagnostics() {
        assert!(inside(diagnostic.range), "{:?} outside the packet", diagnostic.kind);
    }
    assert!(view.layers().count() <= usize::from(limits.max_layers));
    assert!(result.tree().len() <= usize::from(limits.max_fields));
    assert!(result.diagnostics().len() <= usize::from(limits.max_diagnostics));

    // Deterministic, including when the result is reused.
    let before = (
        fields,
        result.diagnostics().to_vec(),
        result.endpoints(),
        result.undissected(),
        view.layers().map(|l| (l.protocol(), l.range())).collect::<Vec<_>>(),
    );
    let exhausted = result.tree().len() == usize::from(limits.max_fields);
    let again = engine.dissect(packet, Detail::Fields, &mut out);
    let mut fields = Vec::new();
    for root in again.layers().filter_map(|l| l.root()) {
        fields.push(format!("{:?}", root.range()));
        for f in root.descendants() {
            fields.push(format!("{} {:?} {:?}", f.spec().name, f.range(), f.value()));
        }
    }
    assert_eq!(before.0, fields, "not deterministic");
    assert_eq!(before.1, again.dissection().diagnostics());

    // The fast level agrees with the detailed one.
    if !exhausted {
        let fast = engine.dissect(packet, Detail::Layers, &mut out);
        assert!(fast.dissection().tree().is_empty());
        assert_eq!(before.1, fast.dissection().diagnostics());
        assert_eq!(before.2, fast.dissection().endpoints());
        assert_eq!(before.3, fast.dissection().undissected());
        let layers = fast.layers().map(|l| (l.protocol(), l.range())).collect::<Vec<_>>();
        assert_eq!(before.4, layers);
    }
}
