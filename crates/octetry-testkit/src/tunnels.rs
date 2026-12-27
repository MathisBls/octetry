//! Packets carried inside other packets.

use crate::{Ipv4Builder, build::checksum, ethernet, tcp, udp};

const HOST: [u8; 4] = [192, 168, 1, 10];
const PEER: [u8; 4] = [192, 0, 2, 1];

/// `WireGuard` message of `len` bytes: type, three zeros, then increasing bytes.
pub fn wireguard(kind: u8, len: usize) -> Vec<u8> {
    let rest = (1..=u8::MAX).cycle().take(len.saturating_sub(4));
    [kind, 0, 0, 0].into_iter().chain(rest).collect()
}

/// VXLAN header and the frame it carries.
pub fn vxlan(network: u32, frame: &[u8]) -> Vec<u8> {
    [&[8, 0, 0, 0][..], &(network << 8).to_be_bytes(), frame].concat()
}

/// GRE header without options, or with a checksum, a key and a sequence number.
pub fn gre(protocol: u16, all_options: bool, payload: &[u8]) -> Vec<u8> {
    let flags: u16 = if all_options { 0xB000 } else { 0 };
    let mut packet = [flags.to_be_bytes(), protocol.to_be_bytes()].concat();
    if all_options {
        packet.extend([0, 0, 0, 0, 0, 0, 0x12, 0x34, 0, 0, 0, 5]);
    }
    packet.extend(payload);
    if all_options {
        let sum = checksum(&[&packet]);
        packet[4..6].copy_from_slice(&sum.to_be_bytes());
    }
    packet
}

/// One frame per kind of tunnel and of message.
pub fn tunnel_frames() -> Vec<Vec<u8>> {
    let inner =
        Ipv4Builder::new(6, [10, 0, 0, 1], [10, 0, 0, 2]).build(&tcp(50000, 443, 2, &[], &[]));
    let over = |protocol, payload: &[u8]| {
        ethernet(0x0800, &Ipv4Builder::new(protocol, HOST, PEER).build(payload))
    };
    let mut frames: Vec<_> = [(1, 148), (2, 92), (3, 64), (4, 32), (4, 128)]
        .map(|(kind, len)| over(17, &udp(51820, 51820, &wireguard(kind, len))))
        .into();
    frames.push(over(17, &udp(50000, 4789, &vxlan(42, &ethernet(0x0800, &inner)))));
    frames.push(over(47, &gre(0x0800, false, &inner)));
    frames.push(over(47, &gre(0x6558, true, &ethernet(0x0800, &inner))));
    frames
}
