use crate::{
    Address, ByteRange, Detail, Diagnostic, DiagnosticKind, Dissection, FieldSpec, NodeId,
    ProtocolId, ResourceLimits, Stop, StoredValue,
};

/// Remaining bytes of a layer, with two distinct bounds: what was captured
/// (`captured`) and what existed according to the lengths (`wire_len`).
/// This is what separates a truncated packet from a malformed one.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    data: &'a [u8],
    offset: u32,
    wire_len: u32,
    fragmented: bool,
}

impl<'a> Input<'a> {
    pub(crate) fn new(data: &'a [u8], wire_len: u32) -> Self {
        Self { data, offset: 0, wire_len, fragmented: false }
    }
    /// Captured bytes left.
    pub fn captured(&self) -> &'a [u8] {
        self.data
    }
    /// Absolute position in the packet.
    pub fn offset(&self) -> u32 {
        self.offset
    }
    /// Announced length left; may exceed what was captured.
    pub fn wire_len(&self) -> u32 {
        self.wire_len
    }
    /// True if later IP fragments carry more bytes: a length exceeding
    /// `wire_len` is then expected.
    pub fn is_fragmented(&self) -> bool {
        self.fragmented
    }
    /// Range of the bytes that were actually captured.
    pub fn range(&self) -> ByteRange {
        ByteRange::at(self.offset, u32::try_from(self.data.len()).unwrap_or(u32::MAX))
    }
    /// Restricts to `len` announced bytes (IPv4 total length, without padding).
    /// Never extends.
    #[must_use]
    pub fn truncate(self, len: u32) -> Self {
        let keep = usize::try_from(len).unwrap_or(usize::MAX);
        Self {
            data: self.data.get(..keep).unwrap_or(self.data),
            wire_len: self.wire_len.min(len),
            ..self
        }
    }
    /// Marks the payload of a first IP fragment.
    #[must_use]
    pub fn first_fragment(self) -> Self {
        Self { fragmented: true, ..self }
    }
    pub(crate) fn advance(&mut self, len: u32) -> Option<&'a [u8]> {
        if len > self.wire_len {
            return None;
        }
        let (head, tail) = self.data.split_at_checked(usize::try_from(len).ok()?)?;
        self.offset = self.offset.checked_add(len)?;
        self.data = tail;
        self.wire_len -= len;
        Some(head)
    }
}

/// Access of a dissector to the result being built.
pub struct DissectionContext<'d> {
    pub(crate) out: &'d mut Dissection,
    pub(crate) limits: ResourceLimits,
    pub(crate) detail: Detail,
    pub(crate) protocol: Option<ProtocolId>,
    pub(crate) parent: Option<NodeId>,
    pub(crate) depth: u8,
    pub(crate) exhausted: bool,
    /// End of the last byte consumed: delimits what is left after an error.
    pub(crate) consumed: u32,
}

impl DissectionContext<'_> {
    /// Records a non-blocking diagnostic.
    pub fn report(&mut self, kind: DiagnosticKind, range: ByteRange) {
        if self.out.diagnostics.len() < usize::from(self.limits.max_diagnostics) {
            self.out.diagnostics.push(Diagnostic { kind, protocol: self.protocol, range });
        }
    }
    /// Records a diagnostic that ends this layer.
    pub fn fail(&mut self, kind: DiagnosticKind, range: ByteRange) -> Stop {
        self.report(kind, range);
        Stop(())
    }
    fn exhaust(&mut self, range: ByteRange) {
        if !self.exhausted {
            self.exhausted = true;
            self.report(DiagnosticKind::ResourceLimit, range);
        }
    }
    /// Adds a field. No effect in `Detail::Layers` mode.
    pub fn add(&mut self, spec: &'static FieldSpec, value: StoredValue, range: ByteRange) {
        self.insert(spec, value, range);
    }
    fn insert(
        &mut self,
        spec: &'static FieldSpec,
        value: StoredValue,
        range: ByteRange,
    ) -> Option<NodeId> {
        if self.detail == Detail::Layers || self.exhausted {
            return None;
        }
        if self.out.tree.len() >= usize::from(self.limits.max_fields) {
            self.exhaust(range);
            return None;
        }
        self.out.tree.push(spec, value, range, self.parent)
    }
    /// Adds a field with children. It is always closed, even if `body` leaves through `?`.
    pub fn group<R>(
        &mut self,
        spec: &'static FieldSpec,
        value: StoredValue,
        range: ByteRange,
        body: impl FnOnce(&mut Self) -> R,
    ) -> R {
        if self.depth >= self.limits.max_depth {
            self.exhaust(range);
        }
        let id = self.insert(spec, value, range);
        let (outer, depth) = (self.parent, self.depth);
        self.parent = id.or(outer);
        self.depth = depth.saturating_add(1);
        let result = body(self);
        self.depth = depth;
        self.parent = outer;
        if let Some(id) = id {
            self.out.tree.close(id);
        }
        result
    }
    /// Declares the addresses of the layer.
    pub fn set_addresses(&mut self, src: Address, dst: Address) {
        self.out.endpoints.addresses = Some((src, dst));
        self.out.endpoints.ports = None;
    }
    /// Declares the ports of the layer.
    pub fn set_ports(&mut self, src: u16, dst: u16) {
        self.out.endpoints.ports = Some((src, dst));
    }

    /// Consumes `len` bytes without emitting a field.
    pub fn take<'a>(
        &mut self,
        input: &mut Input<'a>,
        len: u32,
    ) -> Result<(&'a [u8], ByteRange), Stop> {
        let start = input.offset;
        if let Some(bytes) = input.advance(len) {
            self.consumed = self.consumed.max(input.offset);
            return Ok((bytes, ByteRange::at(start, len)));
        }
        let range = input.range();
        let kind = if len <= input.wire_len {
            DiagnosticKind::CaptureTruncated { needed: len, available: range.len() }
        } else if input.fragmented {
            DiagnosticKind::ContinuesInFragment { needed: len, available: input.wire_len }
        } else {
            DiagnosticKind::UnexpectedEnd { needed: len, available: input.wire_len }
        };
        Err(self.fail(kind, range))
    }
    /// Consumes `N` bytes that `spec` describes. On failure, `spec` is emitted as
    /// `Unavailable`; on success the caller emits the decoded fields.
    pub fn array<const N: usize>(
        &mut self,
        input: &mut Input<'_>,
        spec: &'static FieldSpec,
    ) -> Result<([u8; N], ByteRange), Stop> {
        let len = u32::try_from(N).unwrap_or(u32::MAX);
        let at = ByteRange::at(input.offset, 0);
        let result = match self.take(input, len) {
            Ok((bytes, range)) => match bytes.try_into() {
                Ok(array) => return Ok((array, range)),
                Err(_) => Err(self.fail(DiagnosticKind::MalformedField, range)),
            },
            Err(stop) => Err(stop),
        };
        self.add(spec, StoredValue::Unavailable, at);
        result
    }
    /// Reads and emits a `u8`.
    pub fn u8(&mut self, input: &mut Input<'_>, spec: &'static FieldSpec) -> Result<u8, Stop> {
        let ([value], range) = self.array(input, spec)?;
        self.add(spec, StoredValue::Unsigned(value.into()), range);
        Ok(value)
    }
    /// Reads and emits a big-endian `u16`.
    pub fn u16(&mut self, input: &mut Input<'_>, spec: &'static FieldSpec) -> Result<u16, Stop> {
        let (raw, range) = self.array(input, spec)?;
        let value = u16::from_be_bytes(raw);
        self.add(spec, StoredValue::Unsigned(value.into()), range);
        Ok(value)
    }
    /// Reads and emits a big-endian `u32`.
    pub fn u32(&mut self, input: &mut Input<'_>, spec: &'static FieldSpec) -> Result<u32, Stop> {
        let (raw, range) = self.array(input, spec)?;
        let value = u32::from_be_bytes(raw);
        self.add(spec, StoredValue::Unsigned(value.into()), range);
        Ok(value)
    }
}
