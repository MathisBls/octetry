use crate::{
    Address, ByteRange, Detail, Diagnostic, DiagnosticKind, Dissection, FieldSpec, NodeId,
    ProtocolId, ResourceLimits, Stop, StoredValue, value::BuiltText,
};
use std::net::{Ipv4Addr, Ipv6Addr};

/// IP addresses covered by the checksum of the transport protocols
/// (RFC 9293 section 3.1, RFC 8200 section 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PseudoHeader {
    /// IPv4 addresses.
    V4 {
        /// Source.
        src: Ipv4Addr,
        /// Final destination.
        dst: Ipv4Addr,
    },
    /// IPv6 addresses.
    V6 {
        /// Source.
        src: Ipv6Addr,
        /// Final destination.
        dst: Ipv6Addr,
    },
}

/// Bytes of rebuilt text kept per packet. Compression lets a small message name long
/// texts many times over.
const MAX_BUILT_TEXT: u32 = 256 * 1024;

/// Remaining bytes of a layer, with two distinct bounds: what was captured
/// (`captured`) and what existed according to the lengths (`wire_len`).
/// This is what separates a truncated packet from a malformed one.
#[derive(Debug, Clone, Copy)]
pub struct Input<'a> {
    data: &'a [u8],
    offset: u32,
    wire_len: u32,
    fragmented: bool,
    in_stream: bool,
    pseudo_header: Option<PseudoHeader>,
}

impl<'a> Input<'a> {
    pub(crate) fn new(data: &'a [u8], wire_len: u32) -> Self {
        Self { data, offset: 0, wire_len, fragmented: false, in_stream: false, pseudo_header: None }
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
            in_stream: self.in_stream && len > self.wire_len,
            ..self
        }
    }
    /// Marks the payload of a first IP fragment.
    #[must_use]
    pub fn first_fragment(self) -> Self {
        Self { fragmented: true, ..self }
    }
    /// Marks part of a byte stream: a structure exceeding it continues later instead of
    /// being malformed. `truncate` to a length that fits lifts the mark.
    #[must_use]
    pub fn in_stream(self) -> Self {
        Self { in_stream: true, ..self }
    }
    /// Attaches the addresses that transport checksums cover, or removes them.
    ///
    /// Attach them only when the end of the datagram is known from a consistent
    /// length: this is what allows a checksum to be judged.
    #[must_use]
    pub fn with_pseudo_header(self, pseudo_header: Option<PseudoHeader>) -> Self {
        Self { pseudo_header, ..self }
    }
    /// Addresses attached by the network layer. They follow the payload across layers.
    pub fn pseudo_header(&self) -> Option<PseudoHeader> {
        self.pseudo_header
    }
    /// Remaining bytes with their pseudo header, only if nothing is missing: neither
    /// cut by the capture, nor in another fragment, nor of uncertain length.
    pub fn whole_datagram(&self) -> Option<(PseudoHeader, &'a [u8])> {
        let is_whole = !self.fragmented && self.range().len() == self.wire_len;
        self.pseudo_header.filter(|_| is_whole).map(|header| (header, self.data))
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
    /// Bytes of rebuilt text, counted at both levels of detail so that they agree.
    pub(crate) text_len: u32,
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
    /// Adds text that is not contiguous in the packet, copied into the result. `range`
    /// designates the bytes it stands for. The total per packet is bounded.
    pub fn add_text(&mut self, spec: &'static FieldSpec, text: &str, range: ByteRange) {
        if self.exhausted {
            return;
        }
        let len = u32::try_from(text.len()).unwrap_or(u32::MAX);
        self.text_len = self.text_len.saturating_add(len);
        if self.text_len > MAX_BUILT_TEXT {
            return self.exhaust(range);
        }
        let start = u32::try_from(self.out.text.len()).unwrap_or(u32::MAX);
        let value = StoredValue::Built(BuiltText(ByteRange::at(start, len)));
        if self.insert(spec, value, range).is_some() {
            self.out.text.push_str(text);
        }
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
    /// Same as `group` when the length is not known in advance: the range goes from `start`
    /// to the last byte consumed by `body`.
    pub fn group_from<R>(
        &mut self,
        spec: &'static FieldSpec,
        value: StoredValue,
        start: u32,
        body: impl FnOnce(&mut Self) -> R,
    ) -> R {
        let mut id = None;
        let outer = self.parent;
        let result = self.group(spec, value, ByteRange::at(start, 0), |cx| {
            id = cx.parent.filter(|_| cx.parent != outer);
            body(cx)
        });
        if let (Some(id), Some(range)) = (id, ByteRange::new(start, self.consumed)) {
            self.out.tree.set_range(id, range);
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
        } else if input.in_stream {
            DiagnosticKind::ContinuesInStream { needed: len, available: input.wire_len }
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
