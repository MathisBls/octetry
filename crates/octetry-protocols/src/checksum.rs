use octetry_core::{ByteRange, DissectionContext, FieldSpec, StoredValue};

/// What is known about a checksum. "Unverified" is never presented as a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChecksumStatus {
    Invalid = 0,
    Valid = 1,
    Unverified = 2,
    NotPresent = 3,
}

pub(crate) fn status_name(value: u64) -> Option<&'static str> {
    Some(match value {
        0 => "Invalid",
        1 => "Valid",
        2 => "Unverified",
        3 => "Not present",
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

/// Internet checksum of `data` (RFC 1071), zero when `data` includes a correct one.
pub(crate) fn internet(data: &[u8]) -> u16 {
    let mut sum: u64 = 0;
    for pair in data.chunks(2) {
        let word = match *pair {
            [high, low] => u16::from_be_bytes([high, low]),
            [high] => u16::from_be_bytes([high, 0]),
            _ => 0,
        };
        sum += u64::from(word);
    }
    // One's complement folding: carries are added back until none is left.
    loop {
        match u16::try_from(sum) {
            Ok(folded) => return !folded,
            Err(_) => sum = (sum & 0xFFFF) + (sum >> 16),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::internet;

    #[test]
    fn matches_the_rfc_1071_example() {
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        assert_eq!(internet(&data), !0xddf2);
        assert_eq!(internet(&[]), 0xffff);
        assert_eq!(internet(&[0x12]), !0x1200);
        assert_eq!(internet(&[0xff; 60]), 0);
    }
}
