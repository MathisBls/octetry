use crate::{
    ByteRange, Diagnostic, Dissector, Endpoints, FieldSpec, FieldValue, OpaqueReason, ProtocolId,
    Severity, StoredValue,
};
use std::ptr;

/// Index of a node in the arena.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub(crate) u32);

impl NodeId {
    /// Rank in the dissection: unique within a packet, meaningless across packets.
    pub fn index(self) -> u32 {
        self.0
    }
}

/// Stored node. Fields are private: the memory layout may evolve.
#[derive(Debug, Clone, Copy)]
pub struct FieldNode {
    pub(crate) spec: &'static FieldSpec,
    pub(crate) value: StoredValue,
    pub(crate) range: ByteRange,
    pub(crate) parent: u32,
    pub(crate) subtree_end: u32,
}

const NO_PARENT: u32 = u32::MAX;
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<FieldNode>() == 48);

/// Pre-order arena: the subtree of `i` occupies `i..subtree_end`.
#[derive(Debug, Default)]
pub struct FieldTree {
    nodes: Vec<FieldNode>,
}

impl FieldTree {
    /// Number of nodes.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
    /// True if there are no nodes.
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
    fn node(&self, id: u32) -> Option<&FieldNode> {
        self.nodes.get(usize::try_from(id).ok()?)
    }
    pub(crate) fn push(
        &mut self,
        spec: &'static FieldSpec,
        value: StoredValue,
        range: ByteRange,
        parent: Option<NodeId>,
    ) -> Option<NodeId> {
        let id = u32::try_from(self.nodes.len()).ok().filter(|&i| i < NO_PARENT)?;
        let parent = parent.map_or(NO_PARENT, |p| p.0);
        self.nodes.push(FieldNode { spec, value, range, parent, subtree_end: id + 1 });
        Some(NodeId(id))
    }
    pub(crate) fn close(&mut self, id: NodeId) {
        let end = u32::try_from(self.nodes.len()).unwrap_or(NO_PARENT);
        if let Some(n) = usize::try_from(id.0).ok().and_then(|i| self.nodes.get_mut(i)) {
            n.subtree_end = end;
        }
    }
    pub(crate) fn set_range(&mut self, id: NodeId, range: ByteRange) {
        if let Some(n) = usize::try_from(id.0).ok().and_then(|i| self.nodes.get_mut(i)) {
            n.range = range;
        }
    }
}

/// Identified layer, even if its content is partial.
#[derive(Clone, Copy)]
pub struct Layer {
    pub(crate) dissector: &'static dyn Dissector,
    pub(crate) node: Option<NodeId>,
    pub(crate) range: ByteRange,
}

/// Bytes left uninterpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Undissected {
    /// Bytes concerned.
    pub range: ByteRange,
    /// Reason.
    pub reason: OpaqueReason,
}

/// Overall verdict, derived from the diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketStatus {
    /// Nothing beyond notes and warnings.
    Complete,
    /// Cut short by the capture or by IP fragmentation, without any error.
    Truncated,
    /// At least one protocol error.
    Malformed,
}

/// Dissection result: owns its data, has no lifetime, and is reusable.
#[derive(Default)]
pub struct Dissection {
    pub(crate) tree: FieldTree,
    pub(crate) layers: Vec<Layer>,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) undissected: Option<Undissected>,
    pub(crate) endpoints: Endpoints,
    /// The capture holds fewer bytes than the wire did.
    pub(crate) cut: bool,
    /// Arena of `StoredValue::Built`, bounded by `MAX_BUILT_TEXT`.
    pub(crate) text: String,
}

impl Dissection {
    pub(crate) fn clear(&mut self) {
        self.tree.nodes.clear();
        self.layers.clear();
        self.diagnostics.clear();
        self.undissected = None;
        self.endpoints = Endpoints::default();
        self.cut = false;
        self.text.clear();
    }
    /// Diagnostics, in discovery order.
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }
    /// Bytes that were not decoded.
    pub fn undissected(&self) -> Option<Undissected> {
        self.undissected
    }
    /// Endpoints of the innermost layer.
    pub fn endpoints(&self) -> Endpoints {
        self.endpoints
    }
    /// Raw tree.
    pub fn tree(&self) -> &FieldTree {
        &self.tree
    }
    /// Overall verdict. A packet whose payload alone was cut is `Truncated` too,
    /// although it needs no diagnostic: every header was decoded.
    pub fn status(&self) -> PacketStatus {
        if self.diagnostics.iter().any(|d| d.kind.severity() == Severity::Error) {
            PacketStatus::Malformed
        } else if self.cut || self.diagnostics.iter().any(|d| d.kind.is_incomplete()) {
            PacketStatus::Truncated
        } else {
            PacketStatus::Complete
        }
    }
}

/// Safe pairing of a result with the bytes it came from.
#[derive(Clone, Copy)]
pub struct DissectionView<'a> {
    pub(crate) dissection: &'a Dissection,
    pub(crate) bytes: &'a [u8],
}

impl<'a> DissectionView<'a> {
    /// Underlying result.
    pub fn dissection(self) -> &'a Dissection {
        self.dissection
    }
    /// Layers, outermost first.
    pub fn layers(self) -> impl DoubleEndedIterator<Item = LayerView<'a>> {
        self.dissection.layers.iter().map(move |layer| LayerView { view: self, layer })
    }
    /// Field by identifier (selection in a user interface).
    pub fn field(self, id: NodeId) -> Option<FieldRef<'a>> {
        let node = self.dissection.tree.node(id.0)?;
        Some(FieldRef { view: self, node, id })
    }
    /// All occurrences of a field, including repeated ones.
    pub fn find(self, spec: &'static FieldSpec) -> impl Iterator<Item = FieldRef<'a>> {
        self.span(0, self.dissection.tree.len()).filter(move |f| ptr::eq(f.node.spec, spec))
    }
    fn span(self, from: u32, to: usize) -> impl Iterator<Item = FieldRef<'a>> {
        (from..u32::try_from(to).unwrap_or(NO_PARENT)).filter_map(move |i| self.field(NodeId(i)))
    }
}

/// A layer and its fields.
#[derive(Clone, Copy)]
pub struct LayerView<'a> {
    view: DissectionView<'a>,
    layer: &'a Layer,
}

impl<'a> LayerView<'a> {
    /// Protocol.
    pub fn protocol(self) -> ProtocolId {
        self.layer.dissector.protocol()
    }
    /// Bytes covered by the header.
    pub fn range(self) -> ByteRange {
        self.layer.range
    }
    /// Root node; `None` in `Detail::Layers` mode.
    pub fn root(self) -> Option<FieldRef<'a>> {
        self.view.field(self.layer.node?)
    }
    /// First occurrence of a field within this layer only.
    pub fn get(self, spec: &'static FieldSpec) -> Option<FieldValue<'a>> {
        self.root()?.descendants().find(|f| ptr::eq(f.node.spec, spec)).map(|f| f.value())
    }
    /// Text of the "Info" column, written on demand. Empty in `Detail::Layers` mode.
    pub fn write_info(self, out: &mut dyn std::fmt::Write) -> std::fmt::Result {
        self.layer.dissector.write_info(self, out)
    }
}

/// Resolved field.
#[derive(Clone, Copy)]
pub struct FieldRef<'a> {
    view: DissectionView<'a>,
    node: &'a FieldNode,
    id: NodeId,
}

impl<'a> FieldRef<'a> {
    /// Identifier, stable until the dissection is redone.
    pub fn id(self) -> NodeId {
        self.id
    }
    /// Static description.
    pub fn spec(self) -> &'static FieldSpec {
        self.node.spec
    }
    /// Typed value.
    pub fn value(self) -> FieldValue<'a> {
        self.node.value.resolve_with(self.view.bytes, &self.view.dissection.text)
    }
    /// Bytes to highlight.
    pub fn range(self) -> ByteRange {
        self.node.range
    }
    /// Parent.
    pub fn parent(self) -> Option<FieldRef<'a>> {
        self.view.field(NodeId(self.node.parent))
    }
    /// Descendants in pre-order: a contiguous scan.
    pub fn descendants(self) -> impl Iterator<Item = FieldRef<'a>> {
        let end = usize::try_from(self.node.subtree_end).unwrap_or(0);
        self.view.span(self.id.0 + 1, end)
    }
    /// Direct children, skipping over subtrees.
    pub fn children(self) -> impl Iterator<Item = FieldRef<'a>> {
        let (view, end) = (self.view, self.node.subtree_end);
        let first = Some(self.id.0 + 1).filter(|&i| i < end);
        std::iter::successors(first.and_then(|i| view.field(NodeId(i))), move |f| {
            let next = f.node.subtree_end;
            if next < end { view.field(NodeId(next)) } else { None }
        })
    }
}
