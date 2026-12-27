//! Messages of the local network: time, multicast groups and discovery of devices.

use crate::{Ipv4Builder, build::checksum, ethernet, udp};

/// NTP message: first byte and stratum, then the reference and the four times.
pub fn ntp(first: u8, stratum: u8, reference: [u8; 4], times: [u64; 4]) -> Vec<u8> {
    // Poll 2^6 s, precision 2^-20 s, root delay 0.5 s, root dispersion 0.25 s.
    let fixed = [first, stratum, 6, 0xEC, 0, 0, 0x80, 0, 0, 0, 0x40, 0];
    [&fixed[..], &reference, &times.map(u64::to_be_bytes).concat()].concat()
}

/// IGMP message with its checksum.
pub fn igmp(kind: u8, code: u8, rest: &[u8]) -> Vec<u8> {
    let mut message = [&[kind, code, 0, 0], rest].concat();
    let sum = checksum(&[&message]);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    message
}

/// LLDP element.
pub fn lldp_element(kind: u8, content: &[u8]) -> Vec<u8> {
    let len = u16::try_from(content.len()).expect("element too long");
    [&(u16::from(kind) << 9 | len).to_be_bytes()[..], content].concat()
}

/// LLDP message of a switch.
pub fn lldp(ttl: u8) -> Vec<u8> {
    [
        lldp_element(1, &[4, 2, 0, 0, 0, 0, 9]),
        lldp_element(2, b"\x05ge-0/0/7"),
        lldp_element(3, &[0, ttl]),
        lldp_element(4, b"Room 12"),
        lldp_element(5, b"switch-1"),
        lldp_element(6, b"Example OS 4.2"),
        lldp_element(7, &[0, 0x14, 0, 4]),
        lldp_element(8, &[5, 1, 192, 168, 1, 2, 2, 0, 0, 0, 7, 0]),
        lldp_element(127, &[0, 0x12, 0x0F, 1, 3, 0x6C]),
        lldp_element(0, &[]),
    ]
    .concat()
}

/// SSDP message: start line, then headers.
pub fn ssdp(lines: &[&str]) -> Vec<u8> {
    [lines, &["", ""]].concat().join("\r\n").into_bytes()
}

/// One frame per kind of message.
pub fn local_frames() -> Vec<Vec<u8>> {
    const HOST: [u8; 4] = [192, 168, 1, 10];
    const TIME: u64 = 0xE8FE_6F80_8000_0000;
    let over_udp = |port, dst, payload: &[u8]| {
        ethernet(0x0800, &Ipv4Builder::new(17, HOST, dst).build(&udp(port, port, payload)))
    };
    let over_ip =
        |dst, payload: &[u8]| ethernet(0x0800, &Ipv4Builder::new(2, HOST, dst).build(payload));
    let group = [239, 255, 255, 250];
    vec![
        over_udp(123, [192, 0, 2, 1], &ntp(0x23, 0, [0; 4], [0, 0, 0, TIME])),
        over_udp(123, [192, 0, 2, 1], &ntp(0x24, 1, *b"GPS\0", [TIME; 4])),
        over_ip([224, 0, 0, 1], &igmp(0x11, 100, &[0, 0, 0, 0, 2, 125, 0, 1, 10, 0, 0, 1])),
        over_ip(group, &igmp(0x16, 0, &group)),
        over_ip([224, 0, 0, 22], &igmp(0x22, 0, &[0, 0, 0, 1, 4, 0, 0, 0, 239, 255, 255, 250])),
        ethernet(0x88CC, &lldp(120)),
        over_udp(
            1900,
            group,
            &ssdp(&["M-SEARCH * HTTP/1.1", "MAN: \"ssdp:discover\"", "MX: 2", "ST: ssdp:all"]),
        ),
        over_udp(
            1900,
            group,
            &ssdp(&["NOTIFY * HTTP/1.1", "NT: upnp:rootdevice", "NTS: ssdp:alive"]),
        ),
        over_udp(1900, HOST, &ssdp(&["HTTP/1.1 200 OK", "ST: upnp:rootdevice", "USN: uuid:1"])),
    ]
}
