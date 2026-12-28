//! A made-up session on a home network, opened by the "try the sample" button.

use crate::{
    Ipv4Builder, Pcap, arp, client_hello, dhcp, dns_message, dns_name, dns_record, ethernet, icmp,
    ipv6_with_checksum, server_hello, tcp, tls_record, udp,
};

const LAPTOP: [u8; 4] = [192, 168, 1, 10];
const ROUTER: [u8; 4] = [192, 168, 1, 1];
const PRINTER: [u8; 4] = [192, 168, 1, 40];
const RESOLVER: [u8; 4] = [1, 1, 1, 1];
/// Addresses reserved for documentation (RFC 5737).
const WEB: [u8; 4] = [203, 0, 113, 80];
const DOCS: [u8; 4] = [198, 51, 100, 43];
const LAPTOP_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
const ROUTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 2];
const START: u32 = 1_780_000_000;
const SYN_OPTIONS: [u8; 12] = [2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7];
const FIN: u16 = 0x11;
const SYN: u16 = 0x02;
const SYN_ACK: u16 = 0x12;
const ACK: u16 = 0x10;
const PSH_ACK: u16 = 0x18;
const RST_ACK: u16 = 0x14;

#[derive(Default)]
struct Session {
    /// Microseconds since the start.
    clock: u32,
    frames: Vec<(u32, Vec<u8>)>,
}

/// One TCP connection opened by the laptop. Index 0 is the laptop, 1 the server.
struct Connection {
    server: [u8; 4],
    ports: [u16; 2],
    next: [u32; 2],
}

impl Session {
    /// Capture file with every frame.
    fn finish(&self) -> Vec<u8> {
        let file = Pcap::new(false, false, 262_144, 1);
        let write = |file: Pcap, (at, frame): &(u32, Vec<u8>)| {
            file.packet(START + at / 1_000_000, at % 1_000_000, frame)
        };
        self.frames.iter().fold(file, write).finish()
    }
    fn frame(&mut self, delay: u32, frame: Vec<u8>) {
        self.clock += delay;
        self.frames.push((self.clock, frame));
    }
    fn udp(&mut self, delay: u32, (src, dst): ([u8; 4], [u8; 4]), ports: (u16, u16), data: &[u8]) {
        let datagram = udp(ports.0, ports.1, data);
        self.frame(delay, ip(17, src, dst, datagram, 6));
    }
    fn lookup(&mut self, port: u16, name: &str, address: [u8; 4]) {
        let question = [dns_name(name), vec![0, 1, 0, 1]].concat();
        let query = dns_message(0x0100, std::slice::from_ref(&question), [&[], &[], &[]]);
        let answer = dns_record(&[0xC0, 12], 1, 1, &address);
        let response = dns_message(0x8180, &[question], [&[answer], &[], &[]]);
        self.udp(41_000, (LAPTOP, RESOLVER), (port, 53), &query);
        self.udp(11_800, (RESOLVER, LAPTOP), (53, port), &response);
    }
    fn connect(&mut self, server: [u8; 4], ports: [u16; 2]) -> Connection {
        let first = u32::from(ports[0]);
        let mut tcp = Connection { server, ports, next: [first * 40_503, first * 65_599] };
        self.send(&mut tcp, 0, 2_100, SYN, &[]);
        self.send(&mut tcp, 1, 18_400, SYN_ACK, &[]);
        self.send(&mut tcp, 0, 160, ACK, &[]);
        tcp
    }
    fn send(&mut self, on: &mut Connection, from: usize, delay: u32, flags: u16, data: &[u8]) {
        let seq = on.next[from];
        self.send_at(on, from, delay, (flags, seq), data);
        let marks = u32::from(flags & SYN != 0) + u32::from(flags & 1 != 0);
        let len = u32::try_from(data.len()).expect("payload too long");
        on.next[from] = seq.wrapping_add(len + marks);
    }
    /// Same, at a given sequence number: a retransmission.
    fn send_at(
        &mut self,
        on: &Connection,
        from: usize,
        delay: u32,
        (flags, seq): (u16, u32),
        data: &[u8],
    ) {
        let options: &[u8] = if flags & SYN == 0 { &[] } else { &SYN_OPTIONS };
        let mut segment = tcp(on.ports[from], on.ports[1 - from], flags, options, data);
        let ack = if flags & ACK == 0 { 0 } else { on.next[1 - from] };
        segment[4..8].copy_from_slice(&seq.to_be_bytes());
        segment[8..12].copy_from_slice(&ack.to_be_bytes());
        let (src, dst) = if from == 0 { (LAPTOP, on.server) } else { (on.server, LAPTOP) };
        self.frame(delay, ip(6, src, dst, segment, 16));
    }
    fn close(&mut self, on: &mut Connection) {
        self.send(on, 0, 30_000, FIN, &[]);
        self.send(on, 1, 18_000, FIN, &[]);
        self.send(on, 0, 90, ACK, &[]);
    }
}

fn ip(protocol: u8, src: [u8; 4], dst: [u8; 4], payload: Vec<u8>, checksum: usize) -> Vec<u8> {
    let packet = Ipv4Builder::new(protocol, src, dst).build_with_checksum(payload, checksum);
    ipv4(src, dst, &packet)
}

/// Frame between the laptop, first address of `ethernet`, and the other machines.
fn ipv4(src: [u8; 4], dst: [u8; 4], packet: &[u8]) -> Vec<u8> {
    let mut frame = ethernet(0x0800, packet);
    if dst == [255; 4] {
        frame[..6].fill(0xFF);
    }
    if src != LAPTOP && src != [0; 4] {
        frame[6..12].copy_from_slice(&ROUTER_MAC);
    }
    if dst == LAPTOP {
        frame[..6].copy_from_slice(&LAPTOP_MAC);
    }
    frame
}

fn joining(session: &mut Session) {
    let everyone = ([0; 4], [255; 4]);
    let lease = [
        (54, &ROUTER[..]),
        (51, &[0, 1, 0x51, 0x80]),
        (1, &[255, 255, 255, 0]),
        (3, &ROUTER),
        (6, &RESOLVER),
    ];
    let discover = dhcp(1, &[(53, &[1]), (12, b"laptop"), (55, &[1, 3, 6, 15])]);
    let request = dhcp(1, &[(53, &[3]), (50, &LAPTOP), (54, &ROUTER), (12, b"laptop")]);
    let reply = |kind: &'static [u8]| dhcp(2, &[&[(53, kind)], &lease[..]].concat());
    session.udp(0, everyone, (68, 67), &discover);
    session.udp(22_000, (ROUTER, [255; 4]), (67, 68), &reply(&[2]));
    session.udp(900, everyone, (68, 67), &request);
    session.udp(14_000, (ROUTER, [255; 4]), (67, 68), &reply(&[5]));

    let (laptop, router) = ((LAPTOP_MAC, LAPTOP), (ROUTER_MAC, ROUTER));
    let mut who_has = ethernet(0x0806, &arp(1, laptop, ([0; 6], ROUTER)));
    who_has[..6].fill(0xFF);
    session.frame(3_000, who_has);
    let mut is_at = ethernet(0x0806, &arp(2, router, laptop));
    is_at[..6].copy_from_slice(&LAPTOP_MAC);
    is_at[6..12].copy_from_slice(&ROUTER_MAC);
    session.frame(700, is_at);

    let link = |last| [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last];
    let mut routers = [0; 16];
    (routers[0], routers[1], routers[15]) = (0xff, 2, 2);
    let solicitation = icmp(false, 133, 0, [0; 4], &[1, 1, 2, 0, 0, 0, 0, 1]);
    let solicitation = ipv6_with_checksum((link(1), routers), (58, &[]), (58, 2), solicitation);
    session.frame(5_000, ethernet(0x86DD, &solicitation));
}

fn web_page(session: &mut Session) {
    session.lookup(53_122, "www.example.com", WEB);
    let mut tcp = session.connect(WEB, [53_200, 80]);
    let request = "GET / HTTP/1.1\r\nHost: www.example.com\r\nUser-Agent: demo/1.0\r\n\
                   Accept: text/html\r\n\r\n";
    session.send(&mut tcp, 0, 400, PSH_ACK, request.as_bytes());
    session.send(&mut tcp, 1, 19_000, ACK, &[]);
    let mut page =
        String::from("<!doctype html>\n<title>Hello</title>\n<h1>Hello, network!</h1>\n");
    while page.len() < 5_200 {
        page.push_str("<p>Every byte of this page crossed the network in plain text.</p>\n");
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\nServer: demo\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{page}",
        page.len()
    );
    let pieces: Vec<&[u8]> = response.as_bytes().chunks(1_460).collect();
    for (i, piece) in pieces.iter().enumerate() {
        let seq = tcp.next[1];
        session.send(&mut tcp, 1, 1_300, if i == 3 { PSH_ACK } else { ACK }, piece);
        session.send(&mut tcp, 0, 120, ACK, &[]);
        if i == 1 {
            // The acknowledgment was late: the server repeats this part.
            session.send_at(&tcp, 1, 204_000, (ACK, seq), piece);
        }
    }
    session.close(&mut tcp);
}

fn encrypted(session: &mut Session) {
    session.lookup(53_123, "docs.example.org", DOCS);
    let mut tcp = session.connect(DOCS, [53_201, 443]);
    let hello = client_hello("docs.example.org");
    let (start, end) = hello.split_at(1_200);
    session.send(&mut tcp, 0, 900, ACK, start);
    session.send(&mut tcp, 0, 30, PSH_ACK, end);
    let flight = [server_hello(), tls_record(20, &[1]), tls_record(23, &[0xE7; 900])].concat();
    session.send(&mut tcp, 1, 21_000, PSH_ACK, &flight);
    session.send(
        &mut tcp,
        0,
        800,
        PSH_ACK,
        &[tls_record(20, &[1]), tls_record(23, &[0x3C; 53])].concat(),
    );
    for i in 0..6u8 {
        session.send(&mut tcp, 0, 90_000, PSH_ACK, &tls_record(23, &[0x91 ^ i; 180]));
        session.send(&mut tcp, 1, 24_000, PSH_ACK, &tls_record(23, &[0xA6 ^ i; 1_300]));
        session.send(&mut tcp, 0, 40, ACK, &[]);
    }
    session.close(&mut tcp);
}

fn trouble(session: &mut Session) {
    // Nobody listens on this port of the printer.
    let mut refused = Connection { server: PRINTER, ports: [53_202, 9_100], next: [77_000, 0] };
    session.send(&mut refused, 0, 160_000, SYN, &[]);
    session.send(&mut refused, 1, 600, RST_ACK, &[]);
    // A name that does not exist.
    let question = [dns_name("wiki.example.invalid"), vec![0, 1, 0, 1]].concat();
    let query = dns_message(0x0100, std::slice::from_ref(&question), [&[], &[], &[]]);
    let missing = dns_message(0x8183, &[question], [&[], &[], &[]]);
    session.udp(70_000, (LAPTOP, RESOLVER), (53_124, 53), &query);
    session.udp(12_000, (RESOLVER, LAPTOP), (53, 53_124), &missing);
    // A datagram whose length is impossible.
    let mut broken = udp(40_000, 40_001, b"sensor=21.5");
    broken[4..6].copy_from_slice(&4u16.to_be_bytes());
    let packet = Ipv4Builder::new(17, PRINTER, LAPTOP).build(&broken);
    session.frame(52_000, ipv4(PRINTER, LAPTOP, &packet));
    // A packet damaged on its way.
    let mut damaged = ip(17, PRINTER, LAPTOP, udp(40_000, 40_001, b"sensor=21.6"), 6);
    let last = damaged.len() - 1;
    damaged[last] ^= 0x04;
    session.frame(48_000, damaged);
}

fn ping(session: &mut Session) {
    let data: Vec<u8> = (0..32).map(|i| b'a' + i % 23).collect();
    for i in 1..=4u8 {
        let rest = [0, 1, 0, i];
        let build = |src, dst| Ipv4Builder::new(1, src, dst);
        let request = build(LAPTOP, RESOLVER).build(&icmp(true, 8, 0, rest, &data));
        let reply = build(RESOLVER, LAPTOP).build(&icmp(true, 0, 0, rest, &data));
        session.frame(240_000, ipv4(LAPTOP, RESOLVER, &request));
        session.frame(11_000 + u32::from(i) * 130, ipv4(RESOLVER, LAPTOP, &reply));
    }
}

pub(crate) fn capture() -> Vec<u8> {
    let mut session = Session::default();
    joining(&mut session);
    web_page(&mut session);
    encrypted(&mut session);
    trouble(&mut session);
    ping(&mut session);
    session.finish()
}

/// Exchange recorded by `octetry-content/tests/data/make.py`: its keys, then its bytes.
const HTTPS: &str = include_str!("../../octetry-content/tests/data/tls13-http2.txt");

/// Two web pages over HTTP/2 and TLS 1.3, with the key log that decrypts them.
pub(crate) fn https() -> (Vec<u8>, Vec<u8>) {
    let mut session = Session::default();
    let mut tcp = session.connect([203, 0, 113, 90], [53_300, 443]);
    let mut keys = String::new();
    for line in HTTPS.lines() {
        let (from, hex) = match line.split_at(2) {
            ("> ", hex) => (0, hex),
            ("< ", hex) => (1, hex),
            _ => {
                keys.extend([line, "\n"]);
                continue;
            }
        };
        let digits: Vec<u8> = hex
            .bytes()
            .map(|b| char::from(b).to_digit(16).and_then(|d| d.try_into().ok()).expect("not hex"))
            .collect();
        let bytes: Vec<u8> = digits.chunks(2).map(|pair| pair[0] << 4 | pair[1]).collect();
        for segment in bytes.chunks(1_460) {
            session.send(&mut tcp, from, 5_000, ACK, segment);
        }
    }
    session.close(&mut tcp);
    (session.finish(), keys.into_bytes())
}
