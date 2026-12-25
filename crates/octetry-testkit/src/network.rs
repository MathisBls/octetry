//! Builders and fixtures for the link, network and control protocols.

use crate::{Ipv4Builder, Pcap, build::checksum, ethernet, tcp, udp};

const START: u32 = 1_700_000_000;
const SNAPLEN: u32 = 262_144;

/// The addresses of the `ethernet` builder: source, then destination.
const MAC_A: [u8; 6] = [2, 0, 0, 0, 0, 1];
const MAC_B: [u8; 6] = [2, 0, 0, 0, 0, 2];
const HOST: [u8; 4] = [192, 168, 1, 10];
const GATEWAY: [u8; 4] = [192, 168, 1, 1];
const SERVER: [u8; 4] = [93, 184, 216, 34];

/// An address of 2001:db8::/32, reserved for documentation.
const fn global(last: u8) -> [u8; 16] {
    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
}
const fn link_local(last: u8) -> [u8; 16] {
    [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
}
const fn multicast(last: u8) -> [u8; 16] {
    [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last]
}

/// Prepends a VLAN tag without its own EtherType, which the outer header holds.
pub fn vlan(tag: u16, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    [&tag.to_be_bytes()[..], &ethertype.to_be_bytes(), payload].concat()
}

/// Builds an ARP packet for Ethernet and IPv4.
pub fn arp(operation: u8, sender: ([u8; 6], [u8; 4]), target: ([u8; 6], [u8; 4])) -> Vec<u8> {
    let fixed = [0, 1, 0x08, 0x00, 6, 4, 0, operation];
    [&fixed[..], &sender.0, &sender.1, &target.0, &target.1].concat()
}

/// Builds an IPv6 packet, hop limit 255 as neighbor discovery requires.
pub fn ipv6(next: u8, src: [u8; 16], dst: [u8; 16], payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(payload.len()).expect("payload too long").to_be_bytes();
    [&[0x60, 0, 0, 0][..], &len, &[next, 255], &src, &dst, payload].concat()
}

/// Fills the checksum of `message` at `offset`. `extensions` come before it, and
/// `first` is the protocol of whatever follows the IPv6 header.
pub fn ipv6_with_checksum(
    (src, dst): ([u8; 16], [u8; 16]),
    (first, extensions): (u8, &[u8]),
    (protocol, offset): (u8, usize),
    mut message: Vec<u8>,
) -> Vec<u8> {
    let len = u32::try_from(message.len()).expect("message too long").to_be_bytes();
    let sum = checksum(&[&src, &dst, &len, &[0, 0, 0, protocol], &message]);
    let sum = if sum == 0 { 0xFFFF } else { sum };
    message[offset..offset + 2].copy_from_slice(&sum.to_be_bytes());
    ipv6(first, src, dst, &[extensions, &message].concat())
}

/// Builds an ICMP message for IPv4 with its checksum, or for IPv6 without it.
/// `rest` is the end of the 8-byte header.
pub fn icmp(is_ipv4: bool, kind: u8, code: u8, rest: [u8; 4], data: &[u8]) -> Vec<u8> {
    let mut message = [&[kind, code, 0, 0][..], &rest, data].concat();
    if is_ipv4 {
        let sum = checksum(&[&message]);
        message[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    message
}

/// Neighbor discovery option for the prefix 2001:db8::/64.
pub fn ndp_prefix() -> Vec<u8> {
    let mut option = vec![3, 4, 64, 0xC0];
    option.extend(86_400u32.to_be_bytes());
    option.extend(14_400u32.to_be_bytes());
    option.extend([0; 4]);
    option.extend(global(0));
    option
}

/// Timestamps, one SACK block and padding: 24 bytes.
pub fn tcp_options() -> Vec<u8> {
    let mut options = vec![1, 1, 8, 10];
    options.extend(100_000u32.to_be_bytes());
    options.extend(99_000u32.to_be_bytes());
    options.extend([1, 1, 5, 10]);
    options.extend(3000u32.to_be_bytes());
    options.extend(4000u32.to_be_bytes());
    options
}

/// Linux cooked header, version 1, for a packet sent by an Ethernet interface.
pub fn sll(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let fixed = [0, 4, 0, 1, 0, 6, 2, 0, 0, 0, 0, 1, 0, 0];
    [&fixed[..], &ethertype.to_be_bytes(), payload].concat()
}

/// Linux cooked header, version 2, on interface 3.
pub fn sll2(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let fixed = [0, 0, 0, 0, 0, 3, 0, 1, 4, 6, 2, 0, 0, 0, 0, 1, 0, 0];
    [&ethertype.to_be_bytes()[..], &fixed, payload].concat()
}

fn ipv4_frames() -> Vec<Vec<u8>> {
    let host_to_server = |protocol| Ipv4Builder::new(protocol, HOST, SERVER);
    let v4 = |protocol, src, dst, payload: &[u8]| {
        ethernet(0x0800, &Ipv4Builder::new(protocol, src, dst).build(payload))
    };
    let pad = |mut frame: Vec<u8>| {
        frame.resize(60, 0);
        frame
    };
    let echo = |kind| icmp(true, kind, 0, [0x12, 0x34, 0, 1], b"octetry");
    let ping = Ipv4Builder::new(1, HOST, GATEWAY).build(&echo(8));
    let pong = Ipv4Builder::new(1, GATEWAY, HOST).build(&echo(0));

    // Errors quote the IP header and 8 bytes at least.
    let query = host_to_server(17).build_with_checksum(udp(53122, 53, b"question"), 6);
    let syn = host_to_server(6).build_with_checksum(tcp(53123, 443, 2, &[], &[]), 16);

    let mut routed = host_to_server(17);
    routed.options = [&[7, 11, 8][..], &GATEWAY, &[0; 4], &[0]].concat();
    let mut alert = Ipv4Builder::new(2, HOST, [224, 0, 0, 22]);
    alert.options = vec![0x94, 4, 0, 0];

    let ah = [&[6, 4, 0, 0, 0, 0, 0x10, 1, 0, 0, 0, 7][..], &[0xAA; 12]].concat();
    let mut inner = syn[20..].to_vec();
    inner.splice(0..0, ah);

    let mut offloaded = syn.clone();
    offloaded[36..38].copy_from_slice(&[0xBE, 0xEF]);
    let bad_mss = host_to_server(6).build_with_checksum(tcp(1, 2, 2, &[2, 3, 5, 0], &[]), 16);

    vec![
        pad(ethernet(0x0806, &arp(1, (MAC_A, HOST), ([0; 6], GATEWAY)))),
        pad(ethernet(0x0806, &arp(2, (MAC_B, GATEWAY), (MAC_A, HOST)))),
        pad(ethernet(0x0806, &arp(1, (MAC_A, HOST), ([0; 6], HOST)))),
        ethernet(0x8100, &vlan(0xA064, 0x0800, &ping)),
        ethernet(0x88A8, &vlan(200, 0x8100, &vlan(100, 0x0800, &pong))),
        v4(1, SERVER, HOST, &icmp(true, 3, 3, [0; 4], &query)),
        v4(1, GATEWAY, HOST, &icmp(true, 11, 0, [0; 4], &query[..28])),
        v4(1, GATEWAY, HOST, &icmp(true, 3, 4, [0, 0, 0x05, 0x78], &syn[..28])),
        v4(1, GATEWAY, HOST, &icmp(true, 5, 1, [192, 168, 1, 254], &syn[..28])),
        ethernet(0x0800, &routed.build_with_checksum(udp(4000, 5000, b"route"), 6)),
        ethernet(0x0800, &alert.build(&[0x16, 0, 9, 3, 0xE0, 0, 0, 0xFC])),
        v4(51, HOST, SERVER, &inner),
        ethernet(0x0800, &offloaded),
        ethernet(0x0800, &bad_mss),
    ]
}

fn ipv6_frames() -> Vec<Vec<u8>> {
    let (host, server) = (global(0x10), global(0x20));
    let (near, router) = (link_local(1), link_local(2));
    let v6 = |src, dst, message| {
        ethernet(0x86DD, &ipv6_with_checksum((src, dst), (58, &[]), (58, 2), message))
    };
    let source_mac = [&[1, 1][..], &MAC_A].concat();
    let target_mac = [&[2, 1][..], &MAC_B].concat();

    let solicitation = icmp(false, 135, 0, [0; 4], &[&router[..], &source_mac].concat());
    let advertisement = icmp(false, 136, 0, [0xE0, 0, 0, 0], &[&router[..], &target_mac].concat());
    let router_solicitation = icmp(false, 133, 0, [0; 4], &source_mac);
    let dns = [&[25, 3, 0, 0, 0, 0, 0x07, 0x08][..], &global(0x53)].concat();
    let options = [&[0; 8][..], &[1, 1], &MAC_B, &[5, 1, 0, 0, 0, 0, 5, 0xDC], &ndp_prefix(), &dns];
    let router_advertisement = icmp(false, 134, 0, [64, 0x40, 0x07, 0x08], &options.concat());

    let segment = tcp(53123, 443, 0x18, &tcp_options(), b"octetry");
    let plain = ipv6_with_checksum((host, server), (6, &[]), (6, 16), segment.clone());
    let too_big = icmp(false, 2, 0, [0, 0, 5, 0], &plain[..56]);
    let echo = icmp(false, 128, 0, [0x12, 0x34, 0, 2], b"octetry");
    let mut redirect = [&router[..], &server, &[4, 8, 0, 0, 0, 0, 0, 0]].concat();
    redirect.extend(&plain[..56]);
    let redirect = icmp(false, 137, 0, [0; 4], &redirect);

    // Router alert and padding, then a listener report with one record.
    let hop_by_hop = [58, 0, 5, 2, 0, 0, 1, 0];
    let report = icmp(false, 143, 0, [0, 0, 0, 1], &[&[4, 0, 0, 0][..], &multicast(0xFB)].concat());
    let report = ipv6_with_checksum((near, multicast(0x16)), (0, &hop_by_hop), (58, 2), report);

    let destination = [6, 0, 1, 4, 0, 0, 0, 0];
    let with_options =
        ipv6_with_checksum((host, server), (60, &destination), (6, 16), segment.clone());

    // The checksum covers the last segment, which is not the current destination.
    let routing = [&[6, 4, 4, 1, 1, 0, 0, 0][..], &server, &global(0x30)].concat();
    let mut routed = ipv6_with_checksum((host, server), (43, &routing), (6, 16), segment);
    routed[24..40].copy_from_slice(&global(0x30));

    // A UDP datagram of 1008 bytes in two fragments.
    let datagram =
        ipv6_with_checksum((host, server), (17, &[]), (17, 6), udp(4000, 5000, &[0x5A; 1000]));
    let fragment = |header: [u8; 8], part: &[u8]| {
        ethernet(0x86DD, &ipv6(44, host, server, &[&header[..], part].concat()))
    };

    vec![
        v6(near, multicast(2), router_solicitation),
        v6(router, multicast(1), router_advertisement),
        v6(near, multicast(2), solicitation),
        v6(router, near, advertisement),
        v6(host, server, echo),
        v6(router, host, too_big),
        v6(router, host, redirect),
        ethernet(0x86DD, &report),
        ethernet(0x86DD, &with_options),
        ethernet(0x86DD, &routed),
        fragment([17, 0, 0, 1, 0xCA, 0xFE, 0, 1], &datagram[40..544]),
        fragment([17, 0, 0x01, 0xF8, 0xCA, 0xFE, 0, 1], &datagram[544..]),
    ]
}

/// Fixtures of this module, as (file name, contents).
pub(crate) fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let capture = |link_type, frames: &[Vec<u8>]| {
        let file = Pcap::new(false, false, SNAPLEN, link_type);
        let times = (0..).step_by(1000);
        let file = frames.iter().zip(times).fold(file, |f, (data, at)| f.packet(START, at, data));
        file.finish()
    };
    let v4 =
        Ipv4Builder::new(1, HOST, GATEWAY).build(&icmp(true, 8, 0, [0x12, 0x34, 0, 1], b"octetry"));
    let echo = icmp(false, 128, 0, [0x12, 0x34, 0, 2], b"octetry");
    let v6 = ipv6_with_checksum((global(0x10), global(0x20)), (58, &[]), (58, 2), echo);
    let prefixed = |prefix: [u8; 4], packet: &[u8]| [&prefix[..], packet].concat();
    let network = [ipv4_frames(), ipv6_frames()].concat();
    vec![
        ("network.pcap", capture(1, &network)),
        ("raw_ip.pcap", capture(101, &[v4.clone(), v6.clone()])),
        // Families of a little-endian and of a big-endian machine.
        ("loopback.pcap", capture(0, &[prefixed([2, 0, 0, 0], &v4), prefixed([0, 0, 0, 30], &v6)])),
        ("linux_cooked.pcap", capture(113, &[sll(0x0800, &v4), sll(0x86DD, &v6)])),
        ("linux_cooked_v2.pcap", capture(276, &[sll2(0x0800, &v4), sll2(0x86DD, &v6)])),
    ]
}
