//! Splitting of the type-length-value options of IPv4, TCP and IPv6.

use octetry_core::{ByteRange, DiagnosticKind, DissectionContext, StoredValue};

/// What the length byte counts, and which options have none.
#[derive(Clone, Copy)]
pub(crate) enum Format {
    /// IPv4 and TCP: the length covers the whole option. 0 ends the list, 1 is padding.
    Whole,
    /// IPv6: the length covers the data only. 0 is padding.
    Data,
}

/// One well-delimited option.
pub(crate) struct RawOption<'a> {
    pub(crate) kind: u8,
    /// The whole option.
    pub(crate) range: ByteRange,
    /// What follows the type and length bytes.
    pub(crate) data: &'a [u8],
}

impl RawOption<'_> {
    /// Absolute range of `len` bytes at `offset` in the data.
    pub(crate) fn at(&self, offset: u32, len: u32) -> ByteRange {
        ByteRange::at(self.range.start().saturating_add(2).saturating_add(offset), len)
    }
    /// Range of the data.
    pub(crate) fn data_range(&self) -> ByteRange {
        let start = self.range.start().saturating_add(2).min(self.range.end());
        ByteRange::at(start, self.range.end().saturating_sub(start))
    }
    /// The length byte; `None` for an option made of a single byte.
    pub(crate) fn length_field(&self) -> Option<(StoredValue, ByteRange)> {
        let at = ByteRange::at(self.range.start().saturating_add(1), 1);
        (self.range.len() > 1).then(|| (StoredValue::Unsigned(self.range.len().into()), at))
    }
    /// The data if it has exactly `N` bytes; otherwise reports the length of the option.
    pub(crate) fn exact<const N: usize>(
        &self,
        cx: &mut DissectionContext<'_>,
        what: &'static str,
    ) -> Option<[u8; N]> {
        let array = self.data.try_into().ok();
        if array.is_none() {
            let expected = u32::try_from(N).unwrap_or(u32::MAX).saturating_add(2);
            let declared = self.range.len();
            let kind =
                DiagnosticKind::LengthOutOfRange { what, declared, min: expected, max: expected };
            cx.report(kind, self.range);
        }
        array
    }
}

/// Reader over a list of options.
pub(crate) struct Options<'a> {
    rest: &'a [u8],
    offset: u32,
    format: Format,
}

impl<'a> Options<'a> {
    /// `range` is the position of `bytes` in the packet.
    pub(crate) fn new(bytes: &'a [u8], range: ByteRange, format: Format) -> Self {
        Self { rest: bytes, offset: range.start(), format }
    }

    /// Next option. A wrong length is reported and ends the list, because the start of
    /// the following option is unknown. Every call consumes at least one byte.
    pub(crate) fn next(&mut self, cx: &mut DissectionContext<'_>) -> Option<RawOption<'a>> {
        let (&kind, after_kind) = self.rest.split_first()?;
        let start = self.offset;
        let single = match self.format {
            Format::Whole => kind <= 1,
            Format::Data => kind == 0,
        };
        if single {
            let ends = kind == 0 && matches!(self.format, Format::Whole);
            self.rest = if ends { &[] } else { after_kind };
            self.offset = start.saturating_add(1);
            return Some(RawOption { kind, range: ByteRange::at(start, 1), data: &[] });
        }
        let left = u32::try_from(self.rest.len()).unwrap_or(u32::MAX);
        self.rest = &[];
        let Some((&length, after_length)) = after_kind.split_first() else {
            let text = "last option has no length byte";
            cx.report(DiagnosticKind::Malformed(text), ByteRange::at(start, 1));
            return None;
        };
        let (what, declared, min, max, data_len) = match self.format {
            Format::Whole => {
                let len = u32::from(length);
                ("option length", len, 2, left, usize::from(length).checked_sub(2))
            }
            Format::Data => {
                let len = u32::from(length);
                ("option data length", len, 0, left.saturating_sub(2), Some(usize::from(length)))
            }
        };
        let Some((data, rest)) = data_len.and_then(|len| after_length.split_at_checked(len)) else {
            let kind = DiagnosticKind::LengthOutOfRange { what, declared, min, max };
            cx.report(kind, ByteRange::at(start, 2));
            return None;
        };
        let total = left.saturating_sub(u32::try_from(rest.len()).unwrap_or(0));
        self.rest = rest;
        self.offset = start.saturating_add(total);
        Some(RawOption { kind, range: ByteRange::at(start, total), data })
    }
}

/// `N` bytes at `offset`, if present.
pub(crate) fn read<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..)?.first_chunk().copied()
}
