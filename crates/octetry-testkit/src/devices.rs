//! Calls, shared files, connected objects and network equipment.

use crate::{Ipv4Builder, ethernet, tcp, udp};

const HOST: [u8; 4] = [192, 168, 1, 10];
const PEER: [u8; 4] = [192, 0, 2, 1];
const PUSH: u16 = 0x18;

/// STUN message with a fixed transaction number.
pub fn stun(kind: u16, attributes: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, value) in attributes {
        body.extend(kind.to_be_bytes());
        body.extend(u16::try_from(value.len()).expect("short value").to_be_bytes());
        body.extend(*value);
        body.resize(body.len().div_ceil(4) * 4, 0);
    }
    let len = u16::try_from(body.len()).expect("short message").to_be_bytes();
    [&kind.to_be_bytes()[..], &len, &[0x21, 0x12, 0xA4, 0x42], b"twelve bytes", &body].concat()
}

/// RTP packet without options.
pub fn rtp(format: u8, sequence: u16, content: &[u8]) -> Vec<u8> {
    let [high, low] = sequence.to_be_bytes();
    [&[0x80, format, high, low, 0, 0, 0, 160, 0xCA, 0xFE, 0, 1][..], content].concat()
}

/// SMB 2 message with the length that precedes it.
pub fn smb(command: u16, status: Option<u32>, content: &[u8]) -> Vec<u8> {
    let mut message = b"\xFESMB\x40\0\x01\0".to_vec();
    message.extend(status.unwrap_or(0).to_le_bytes());
    message.extend(command.to_le_bytes());
    message.extend([31, 0, u8::from(status.is_some()), 0, 0, 0, 0, 0, 0, 0]);
    message.extend(9u64.to_le_bytes());
    message.extend([0, 0, 0, 0, 5, 0, 0, 0]);
    message.extend(0x1122u64.to_le_bytes());
    message.extend([0; 16]);
    message.extend(content);
    smb_length(&message)
}

/// Length that precedes SMB messages.
pub fn smb_length(messages: &[u8]) -> Vec<u8> {
    let len = u32::try_from(messages.len()).expect("short message");
    [&len.to_be_bytes()[..], messages].concat()
}

/// MQTT message whose content is shorter than 128 bytes.
pub fn mqtt(first: u8, content: &[&[u8]]) -> Vec<u8> {
    let content = content.concat();
    assert!(content.len() < 128, "longer lengths have several bytes");
    [&[first, u8::try_from(content.len()).expect("checked")][..], &content].concat()
}

/// BER element.
pub fn ber(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let content = parts.concat();
    let len = u16::try_from(content.len()).expect("short element");
    let [high, low] = len.to_be_bytes();
    let header = if len < 128 { vec![tag, low] } else { vec![tag, 0x82, high, low] };
    [header, content].concat()
}

/// SNMP message, version 2c, with the given items.
pub fn snmp(operation: u8, error: u8, items: &[Vec<u8>]) -> Vec<u8> {
    let items: Vec<_> = items.iter().map(Vec::as_slice).collect();
    let content =
        [ber(2, &[&[0x12, 0x34]]), ber(2, &[&[error]]), ber(2, &[&[0]]), ber(0x30, &items)]
            .concat();
    ber(0x30, &[&ber(2, &[&[1]]), &ber(4, &[b"public"]), &ber(operation, &[&content])])
}

/// SNMP item: `1.3.6.1.2.1.1.<last>.0` and its value.
pub fn snmp_item(last: u8, value: &[u8]) -> Vec<u8> {
    ber(0x30, &[&ber(6, &[&[0x2B, 6, 1, 2, 1, 1, last, 0]]), value])
}

/// Frame that announces its length, with an LLC header.
pub fn llc(service: u8, content: &[u8]) -> Vec<u8> {
    let len = u16::try_from(content.len() + 3).expect("short frame");
    let mut payload = [&[service, service, 3][..], content].concat();
    payload.resize(payload.len().max(46), 0);
    ethernet(len, &payload)
}

/// Spanning tree configuration message.
pub fn stp(version: u8, flags: u8, cost: u32) -> Vec<u8> {
    let kind = if version == 0 { 0 } else { 2 };
    let mut message = vec![0, 0, version, kind, flags, 0x80, 1, 2, 0, 0, 0, 0, 1];
    message.extend(cost.to_be_bytes());
    message.extend([0x80, 1, 2, 0, 0, 0, 0, 2, 0x80, 4]);
    message.extend([1, 0, 20, 0, 2, 0, 15, 0]);
    if version != 0 {
        message.push(0);
    }
    message
}

const INVITE: &str = "INVITE sip:bob@example.com SIP/2.0\r\n\
    Via: SIP/2.0/UDP 192.0.2.1;branch=z9hG4bK776\r\n\
    From: Alice <sip:alice@example.com>;tag=1928\r\n\
    t: Bob <sip:bob@example.com>\r\n\
    Call-ID: a84b4c76@192.0.2.1\r\nCSeq: 314 INVITE\r\n\
    User-Agent: phone 1.0\r\nContent-Type: application/sdp\r\n\r\nv=0\r\n";

/// Text of an SIP call request.
pub fn sip_invite() -> &'static [u8] {
    INVITE.as_bytes()
}

/// One frame per kind of message.
pub fn device_frames() -> Vec<Vec<u8>> {
    let over = |protocol, payload: &[u8]| {
        ethernet(0x0800, &Ipv4Builder::new(protocol, HOST, PEER).build(payload))
    };
    let datagram = |port, payload: &[u8]| over(17, &udp(50000, port, payload));
    let segment = |port, payload: &[u8]| over(6, &tcp(50000, port, PUSH, &[], payload));
    let hidden = [0, 1, 0x11, 0x2B, 0xE1, 0x12, 0xA6, 0x43];
    let null = ber(5, &[]);
    vec![
        datagram(3478, &stun(0x0001, &[(0x8022, b"game")])),
        datagram(41000, &stun(0x0101, &[(0x0020, &hidden)])),
        datagram(3478, &stun(0x0113, &[(9, b"\0\0\x04\x01Unauthorized")])),
        datagram(3478, &stun(0x0003, &[(0x19, &[17, 0, 0, 0])])),
        datagram(5004, &rtp(0, 7, &[0xFF; 160])),
        datagram(5060, INVITE.as_bytes()),
        segment(5060, b"SIP/2.0 180 Ringing\r\nCSeq: 314 INVITE\r\n\r\n"),
        datagram(5060, b"SIP/2.0 200 OK\r\n\r\n"),
        datagram(5060, b"SIP/2.0 486 Busy Here\r\n\r\n"),
        datagram(5060, b"REGISTER sip:example.com SIP/2.0\r\nTo: <sip:bob@example.com>\r\n\r\n"),
        datagram(5060, b"BYE sip:bob@example.com SIP/2.0\r\n\r\n"),
        datagram(5060, b"OPTIONS sip:bob@example.com SIP/2.0\r\n\r\n"),
        segment(445, &smb(5, None, &[57, 0, 1, 2])),
        segment(445, &smb(8, Some(0), &[17, 0])),
        segment(445, &smb(1, Some(0xC000_0016), &[9, 0])),
        segment(445, &smb(5, Some(0xC000_0022), &[9, 0])),
        segment(445, &smb_length(b"\xFDSMB0123456789abcdef")),
        segment(445, &smb_length(b"\xFFSMBr0123456789")),
        segment(
            1883,
            &mqtt(0x10, &[b"\0\x04MQTT\x04\xC2\0\x3C", b"\0\x06sensor", b"\0\x03bob\0\x07hunter2"]),
        ),
        segment(1883, &mqtt(0x20, &[&[0, 0]])),
        segment(1883, &mqtt(0x20, &[&[0, 5]])),
        segment(1883, &mqtt(0x31, &[b"\0\x0Ckitchen/temp21.5"])),
        segment(1883, &mqtt(0x82, &[b"\0\x01\0\x09kitchen/#\x01"])),
        segment(1883, &mqtt(0x40, &[&[0, 1]])),
        segment(1883, &mqtt(0xC0, &[])),
        segment(1883, &mqtt(0xE0, &[])),
        datagram(161, &snmp(0xA0, 0, &[snmp_item(5, &null)])),
        datagram(161, &snmp(0xA2, 0, &[snmp_item(5, &ber(4, &[b"switch-1"]))])),
        datagram(161, &snmp(0xA3, 0, &[snmp_item(5, &ber(4, &[b"new name"]))])),
        datagram(162, &snmp(0xA7, 0, &[snmp_item(3, &ber(0x43, &[&[1, 0]]))])),
        datagram(161, &ber(0x30, &[&ber(2, &[&[3]]), &ber(0x30, &[b"v3 header"])])),
        llc(0x42, &stp(0, 0, 0)),
        llc(0x42, &stp(2, 0x3C, 20000)),
        llc(0x42, &stp(0, 1, 4)),
    ]
}
