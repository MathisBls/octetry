use crate::tree::Layer;
use crate::{
    ByteRange, CapturedPacket, DiagnosticKind, Dissection, DissectionContext, DissectionView,
    Dissector, DissectorRegistry, Input, Next, OpaqueReason, Route, StoredValue, Undissected,
};

/// Per-packet bounds.
#[derive(Debug, Clone, Copy)]
pub struct ResourceLimits {
    /// Protocol layers (tunnels included).
    pub max_layers: u8,
    /// Nesting depth of fields.
    pub max_depth: u8,
    /// Nodes in the tree.
    pub max_fields: u16,
    /// Diagnostics kept.
    pub max_diagnostics: u16,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self { max_layers: 32, max_depth: 32, max_fields: 16_384, max_diagnostics: 64 }
    }
}

/// Level of analysis. The same dissection code serves both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// Layers, endpoints and diagnostics, without a tree.
    Layers,
    /// Full tree.
    Fields,
}

/// Engine: immutable and shareable between threads.
pub struct Engine {
    registry: DissectorRegistry,
    limits: ResourceLimits,
}

impl Engine {
    /// Creates an engine.
    pub fn new(registry: DissectorRegistry, limits: ResourceLimits) -> Self {
        Self { registry, limits }
    }
    /// Registry in use.
    pub fn registry(&self) -> &DissectorRegistry {
        &self.registry
    }
    /// Dissects into `out`, whose allocations are reused.
    /// Never fails: problems are recorded as diagnostics.
    pub fn dissect<'a>(
        &self,
        packet: CapturedPacket<'a>,
        detail: Detail,
        out: &'a mut Dissection,
    ) -> DissectionView<'a> {
        out.clear();
        let captured = u32::try_from(packet.data.len()).unwrap_or(u32::MAX);
        out.cut = captured < packet.metadata.original_len;
        let mut cx = DissectionContext {
            out,
            limits: self.limits,
            detail,
            protocol: None,
            parent: None,
            depth: 0,
            exhausted: false,
            consumed: 0,
            text_len: 0,
        };
        let wire_len = packet.metadata.original_len.max(captured);
        if captured > packet.metadata.original_len {
            cx.report(
                DiagnosticKind::Anomaly("captured length exceeds original length"),
                ByteRange::at(0, captured),
            );
        }
        let mut next = Next::Protocol(
            Route::LinkType(packet.metadata.link_type.0),
            Input::new(packet.data, wire_len),
        );
        // A loop, not recursion: stack usage does not depend on the packet.
        loop {
            cx.protocol = None;
            let (found, input, reason) = match next {
                Next::Done => break,
                Next::Opaque(reason, input) => (None, input, reason),
                Next::Protocol(route, input) => {
                    let found = self.registry.lookup(route);
                    if found.is_none() {
                        cx.report(DiagnosticKind::UnsupportedProtocol(route), input.range());
                    }
                    (found, input, OpaqueReason::Unsupported)
                }
                Next::Guess(routes, input) => {
                    let accepts = |d: &&dyn Dissector| d.accepts(input);
                    let found =
                        routes.into_iter().find_map(|r| self.registry.lookup(r).filter(accepts));
                    (found.filter(|_| input.wire_len() > 0), input, OpaqueReason::Data)
                }
            };
            let Some(dissector) = found else {
                Self::leave(&mut cx, input, reason);
                break;
            };
            if cx.out.layers.len() >= usize::from(self.limits.max_layers) || cx.exhausted {
                if !cx.exhausted {
                    cx.report(DiagnosticKind::ResourceLimit, input.range());
                }
                Self::leave(&mut cx, input, OpaqueReason::Aborted);
                break;
            }
            let protocol = dissector.protocol();
            cx.protocol = Some(protocol);
            let index = cx.out.layers.len();
            cx.out.layers.push(Layer { dissector, node: None, range: input.range() });
            let root = &protocol.spec().root;
            let mut node = None;
            let result = cx.group(root, StoredValue::None, input.range(), |cx| {
                node = cx.parent;
                dissector.dissect(input, cx)
            });
            // The header ends where the payload starts.
            let end = match &result {
                Ok(Next::Protocol(_, p) | Next::Guess(_, p) | Next::Opaque(_, p)) => p.offset(),
                Ok(Next::Done) => input.range().end(),
                Err(_) => cx.consumed.max(input.offset()),
            };
            let range = ByteRange::new(input.offset(), end).unwrap_or(input.range());
            if let Some(id) = node {
                cx.out.tree.set_range(id, range);
            }
            if let Some(layer) = cx.out.layers.get_mut(index) {
                layer.node = node;
                layer.range = range;
            }
            match result {
                Ok(n) => next = n,
                Err(_) => {
                    // Only the bytes that were not consumed are left to decode.
                    let mut rest = input;
                    rest.advance(cx.consumed.saturating_sub(input.offset()));
                    Self::leave(&mut cx, rest, OpaqueReason::Aborted);
                    break;
                }
            }
        }
        DissectionView { dissection: out, bytes: packet.data }
    }

    fn leave(cx: &mut DissectionContext<'_>, input: Input<'_>, reason: OpaqueReason) {
        let range = input.range();
        if !range.is_empty() {
            cx.out.undissected = Some(Undissected { range, reason });
        }
    }
}
