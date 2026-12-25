use octetry_core::{
    ByteRange, DiagnosticKind, DissectionContext, FieldSpec, Input, PseudoHeader, StoredValue,
};

/// What is known about a checksum. "Unverified" is never presented as a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChecksumStatus {
    Invalid = 0,
    Valid = 1,
    Unverified = 2,
    NotPresent = 3,
    /// The sender left it to the network card, after the point of capture.
    Offloaded = 4,
}

pub(crate) fn status_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Invalid",
        1 => "Valid",
        2 => "Unverified",
        3 => "Not present",
        4 => "Offloaded",
        _ => return None,
    })
}

/// Emits a checksum and its status as a child field.
pub(crate) fn emit(
    cx: &mut DissectionContext<'_>,
    field: &'static FieldSpec,
    status_field: &'static FieldSpec,
    (value, range): (u16, ByteRange),
    status: ChecksumStatus,
) {
    cx.group(field, StoredValue::Unsigned(value.into()), range, |cx| {
        cx.add(status_field, StoredValue::Unsigned(status as u64), range);
    });
}

/// Judges the checksum `found`, given the sum of all the data it covers, itself
/// included. `None` means that the data is incomplete.
pub(crate) fn judge(
    cx: &mut DissectionContext<'_>,
    (found, range): (u16, ByteRange),
    sum: Option<u64>,
) -> ChecksumStatus {
    let Some(sum) = sum else { return ChecksumStatus::Unverified };
    if fold(sum) == u16::MAX {
        return ChecksumStatus::Valid;
    }
    // `found` is one of the words that were added.
    let computed = !fold(sum.saturating_sub(found.into()));
    cx.report(DiagnosticKind::InvalidChecksum { found, computed }, range);
    ChecksumStatus::Invalid
}

/// Judges the checksum of an IPv4 header. Zero is what a system leaves when the network
/// card computes it: captured before the card, such a header is not damaged.
pub(crate) fn judge_header(
    cx: &mut DissectionContext<'_>,
    (found, range): (u16, ByteRange),
    sum: Option<u64>,
) -> ChecksumStatus {
    if found == 0 && sum.is_some_and(|sum| fold(sum) != u16::MAX) {
        return ChecksumStatus::Offloaded;
    }
    judge(cx, (found, range), sum)
}

/// Judges a transport checksum. Systems that let the network card compute it leave in its
/// place zero, or the sum of the pseudo header with or without the length. Captured before
/// the card, such a packet is not damaged: it must not be reported.
pub(crate) fn judge_transport(
    cx: &mut DissectionContext<'_>,
    (found, range): (u16, ByteRange),
    sums: Option<TransportSum>,
) -> ChecksumStatus {
    if let Some(TransportSum { pseudo, len, total }) = sums
        && fold(total) != u16::MAX
        && [0, fold(pseudo), fold(pseudo + u64::from(len))].contains(&found)
    {
        return ChecksumStatus::Offloaded;
    }
    judge(cx, (found, range), sums.map(|sums| sums.total))
}

/// Sums needed to judge a transport checksum.
#[derive(Clone, Copy)]
pub(crate) struct TransportSum {
    /// Addresses and protocol.
    pseudo: u64,
    len: u32,
    /// Everything the checksum covers.
    total: u64,
}

/// Sums over the pseudo header and the first `len` bytes of `datagram`, or `None` if
/// some of them are missing.
pub(crate) fn transport_sum(datagram: Input<'_>, protocol: u8, len: u32) -> Option<TransportSum> {
    let (header, data) = datagram.whole_datagram()?;
    let data = data.get(..usize::try_from(len).ok()?)?;
    let addresses = match header {
        PseudoHeader::V4 { src, dst } => sum(&src.octets()) + sum(&dst.octets()),
        PseudoHeader::V6 { src, dst } => sum(&src.octets()) + sum(&dst.octets()),
    };
    let pseudo = addresses + u64::from(protocol);
    Some(TransportSum { pseudo, len, total: pseudo + u64::from(len) + sum(data) })
}

/// Sum of the 16-bit words of `data` (RFC 1071). Carries are folded at the end: 2^48
/// words would be needed to overflow.
pub(crate) fn sum(data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<2>();
    let sum: u64 = words.iter().map(|word| u64::from(u16::from_be_bytes(*word))).sum();
    sum + rest.first().map_or(0, |&high| u64::from(high) << 8)
}

/// One's complement folding: carries are added back until none is left.
fn fold(mut sum: u64) -> u16 {
    loop {
        match u16::try_from(sum) {
            Ok(folded) => return folded,
            Err(_) => sum = (sum & 0xFFFF) + (sum >> 16),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{fold, sum};

    #[test]
    fn matches_the_rfc_1071_example() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(fold(sum(&data)), 0xddf2);
        assert_eq!(fold(sum(&[])), 0);
        assert_eq!(fold(sum(&[0x12])), 0x1200);
        assert_eq!(fold(sum(&[0xff; 60])), 0xffff);
    }
}
