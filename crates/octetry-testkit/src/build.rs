use std::net::Ipv4Addr;

/// Builds an Ethernet II frame between two locally administered addresses.
pub fn ethernet(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    frame.extend(ethertype.to_be_bytes());
    frame.extend(payload);
    frame
}

/// Builds an IPv4 packet with a correct header checksum.
#[derive(Clone)]
pub struct Ipv4Builder {
    /// Source address.
    pub src: Ipv4Addr,
    /// Destination address.
    pub dst: Ipv4Addr,
    /// Payload protocol.
    pub protocol: u8,
    /// Flags and fragment offset, as transmitted.
    pub fragment: u16,
    /// Options; the length must be a multiple of 4.
    pub options: Vec<u8>,
}

impl Ipv4Builder {
    /// Unfragmented packet without options.
    pub fn new(protocol: u8, src: [u8; 4], dst: [u8; 4]) -> Self {
        let (src, dst) = (src.into(), dst.into());
        Self { src, dst, protocol, fragment: 0x4000, options: Vec::new() }
    }
    /// Assembles the packet.
    pub fn build(&self, payload: &[u8]) -> Vec<u8> {
        assert_eq!(self.options.len() % 4, 0, "unaligned options");
        let header_len = 20 + self.options.len();
        let total = u16::try_from(header_len + payload.len()).expect("packet too long");
        let ihl = u8::try_from(header_len / 4).expect("options too long");
        let mut out = vec![0x40 | ihl, 0];
        out.extend(total.to_be_bytes());
        out.extend(0x1234u16.to_be_bytes());
        out.extend(self.fragment.to_be_bytes());
        out.extend([64, self.protocol, 0, 0]);
        out.extend(self.src.octets());
        out.extend(self.dst.octets());
        out.extend(&self.options);
        let sum = checksum(&[&out]);
        out[10..12].copy_from_slice(&sum.to_be_bytes());
        out.extend(payload);
        out
    }
    /// Fills the transport checksum at `offset`, then assembles the packet.
    pub fn build_with_checksum(&self, mut payload: Vec<u8>, offset: usize) -> Vec<u8> {
        let len = u16::try_from(payload.len()).expect("payload too long").to_be_bytes();
        let (src, dst) = (self.src.octets(), self.dst.octets());
        let sum = checksum(&[&src, &dst, &[0, self.protocol], &len, &payload]);
        // Zero means "no checksum" in UDP; its complement is equivalent.
        let sum = if sum == 0 { 0xFFFF } else { sum };
        payload[offset..offset + 2].copy_from_slice(&sum.to_be_bytes());
        self.build(&payload)
    }
}

/// Every part except the last must have an even length.
pub(crate) fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u16;
    for (i, byte) in parts.concat().into_iter().enumerate() {
        let word = if i % 2 == 0 { u16::from(byte) << 8 } else { u16::from(byte) };
        let (value, carry) = sum.overflowing_add(word);
        sum = value + u16::from(carry);
    }
    !sum
}

/// Builds a UDP datagram without checksum.
pub fn udp(src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(8 + payload.len()).expect("datagram too long");
    let mut out = Vec::new();
    for word in [src, dst, len, 0] {
        out.extend(word.to_be_bytes());
    }
    out.extend(payload);
    out
}

/// Builds a TCP segment; the length of `options` must be a multiple of 4.
pub fn tcp(src: u16, dst: u16, flags: u16, options: &[u8], payload: &[u8]) -> Vec<u8> {
    assert_eq!(options.len() % 4, 0, "unaligned options");
    let words = u16::try_from(5 + options.len() / 4).expect("options too long");
    let mut out = Vec::new();
    out.extend(src.to_be_bytes());
    out.extend(dst.to_be_bytes());
    out.extend(1000u32.to_be_bytes());
    out.extend((if flags & 0x10 == 0 { 0u32 } else { 2000 }).to_be_bytes());
    out.extend((words << 12 | flags).to_be_bytes());
    out.extend(64240u16.to_be_bytes());
    out.extend([0; 4]);
    out.extend(options);
    out.extend(payload);
    out
}

/// Classic pcap file under construction.
pub struct Pcap {
    big_endian: bool,
    bytes: Vec<u8>,
}

impl Pcap {
    /// Writes the file header.
    pub fn new(big_endian: bool, nanos: bool, snaplen: u32, link_type: u32) -> Self {
        let mut file = Self { big_endian, bytes: Vec::new() };
        file.u32(if nanos { 0xA1B2_3C4D } else { 0xA1B2_C3D4 });
        for word in [2u16, 4] {
            let raw = if big_endian { word.to_be_bytes() } else { word.to_le_bytes() };
            file.bytes.extend(raw);
        }
        for word in [0, 0, snaplen, link_type] {
            file.u32(word);
        }
        file
    }
    fn u32(&mut self, value: u32) {
        let raw = if self.big_endian { value.to_be_bytes() } else { value.to_le_bytes() };
        self.bytes.extend(raw);
    }
    /// Appends a fully captured packet.
    #[must_use]
    pub fn packet(self, secs: u32, fraction: u32, data: &[u8]) -> Self {
        let len = u32::try_from(data.len()).expect("packet too long");
        self.record(secs, fraction, len, len, data)
    }
    /// Appends a record with arbitrary lengths.
    #[must_use]
    pub fn record(mut self, secs: u32, fraction: u32, incl: u32, orig: u32, data: &[u8]) -> Self {
        for word in [secs, fraction, incl, orig] {
            self.u32(word);
        }
        self.bytes.extend(data);
        self
    }
    /// File contents.
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// Pcapng file under construction.
pub struct Pcapng {
    big_endian: bool,
    bytes: Vec<u8>,
}

impl Pcapng {
    /// Writes the header of the first section.
    pub fn new(big_endian: bool) -> Self {
        Self { big_endian, bytes: Vec::new() }.section(big_endian)
    }
    /// Starts another section, whose length is left unspecified.
    #[must_use]
    pub fn section(mut self, big_endian: bool) -> Self {
        self.big_endian = big_endian;
        let version = [self.u16(1), self.u16(0)].concat();
        let body = [&self.u32(0x1A2B_3C4D)[..], &version, &[0xFF; 8]].concat();
        self.block(0x0A0D_0D0A, &body)
    }
    fn u16(&self, value: u16) -> [u8; 2] {
        if self.big_endian { value.to_be_bytes() } else { value.to_le_bytes() }
    }
    fn u32(&self, value: u32) -> [u8; 4] {
        if self.big_endian { value.to_be_bytes() } else { value.to_le_bytes() }
    }
    /// Appends a block of any type. The body is padded to a multiple of 4 bytes.
    #[must_use]
    pub fn block(mut self, kind: u32, body: &[u8]) -> Self {
        let padding = body.len().next_multiple_of(4) - body.len();
        let total = u32::try_from(12 + body.len() + padding).expect("block too long");
        let (kind, total) = (self.u32(kind), self.u32(total));
        for part in [&kind, &total, body, &[0; 3][..padding], &total] {
            self.bytes.extend(part);
        }
        self
    }
    /// Describes an interface. Option values are given as they appear in the file.
    #[must_use]
    pub fn interface(self, link_type: u16, snaplen: u32, options: &[(u16, &[u8])]) -> Self {
        let mut body = [self.u16(link_type), self.u16(0)].concat();
        body.extend(self.u32(snaplen));
        for (code, value) in options {
            body.extend(self.u16(*code));
            body.extend(self.u16(u16::try_from(value.len()).expect("option too long")));
            body.extend(*value);
            body.resize(body.len().next_multiple_of(4), 0);
        }
        if !options.is_empty() {
            body.extend([0; 4]);
        }
        self.block(1, &body)
    }
    /// Appends an enhanced packet block, fully captured. `time` is in interface units.
    #[must_use]
    pub fn packet(self, interface: u32, time: u64, data: &[u8]) -> Self {
        let len = u32::try_from(data.len()).expect("packet too long");
        self.record(interface, time, len, len, data)
    }
    /// Appends an enhanced packet block with arbitrary lengths.
    #[must_use]
    pub fn record(self, interface: u32, time: u64, incl: u32, orig: u32, data: &[u8]) -> Self {
        let high = u32::try_from(time >> 32).expect("32 bits");
        let low = u32::try_from(time & 0xFFFF_FFFF).expect("32 bits");
        let fields = [interface, high, low, incl, orig].map(|word| self.u32(word));
        let body = [fields.as_flattened(), data].concat();
        self.block(6, &body)
    }
    /// Appends a simple packet block.
    #[must_use]
    pub fn simple_packet(self, original_len: u32, data: &[u8]) -> Self {
        let body = [&self.u32(original_len)[..], data].concat();
        self.block(3, &body)
    }
    /// File contents.
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}
