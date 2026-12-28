/// Bytes brought by one packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    /// Number of the packet.
    pub packet: u64,
    /// Bytes.
    pub data: Vec<u8>,
}

/// Bytes sent one way, in order, up to the first hole: neither TLS nor HTTP/2 can be read after
/// one. The caller bounds the size.
#[derive(Debug, Clone, Default)]
pub struct Side {
    bytes: Vec<u8>,
    /// Where the bytes of each packet end.
    ends: Vec<(usize, u64)>,
    cut: bool,
}

impl Side {
    /// Adds the bytes that follow. Ignored after a hole.
    pub fn push(&mut self, packet: u64, data: &[u8]) {
        if !self.cut && !data.is_empty() {
            self.bytes.extend_from_slice(data);
            self.ends.push((self.bytes.len(), packet));
        }
    }
    /// Bytes are missing here.
    pub fn gap(&mut self) {
        self.cut = true;
    }
    /// True if a hole stopped this side.
    pub fn is_cut(&self) -> bool {
        self.cut
    }
    /// Bytes before the first hole.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// Packet that brought the byte at this position, or the last one.
    pub(crate) fn packet_at(&self, position: usize) -> u64 {
        let index = self.ends.partition_point(|(end, _)| *end <= position);
        self.ends.get(index).or(self.ends.last()).map_or(0, |(_, packet)| *packet)
    }
}

/// Reads numbers and slices from the front; `None` once too short.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }
    pub fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }
    pub fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    pub fn u24(&mut self) -> Option<usize> {
        let [a, b, c] = self.array()?;
        usize::try_from(u32::from_be_bytes([0, a, b, c])).ok()
    }
    /// Slice preceded by its length on one byte.
    pub fn short(&mut self) -> Option<&'a [u8]> {
        let len = self.u8()?;
        self.take(len.into())
    }
    /// Slice preceded by its length on two bytes.
    pub fn long(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(len.into())
    }
}
