use crate::{Ipv4Builder, Pcap, ethernet, tcp, udp};

const CLIENT: [u8; 4] = [192, 168, 1, 10];
const GATEWAY: [u8; 4] = [192, 168, 1, 1];
const SERVER: [u8; 4] = [93, 184, 216, 34];
const PSH_ACK: u16 = 0x18;

fn be16(len: usize) -> [u8; 2] {
    u16::try_from(len).expect("too long for 16 bits").to_be_bytes()
}

/// `body` preceded by its length on one byte.
fn sized8(body: &[u8]) -> Vec<u8> {
    [&[u8::try_from(body.len()).expect("too long for 8 bits")], body].concat()
}

/// `body` preceded by its length on two bytes.
fn sized16(body: &[u8]) -> Vec<u8> {
    [&be16(body.len()), body].concat()
}

/// Encodes a dotted name, without compression.
pub fn dns_name(name: &str) -> Vec<u8> {
    let labels = name.split('.').filter(|l| !l.is_empty());
    let mut out: Vec<u8> = labels.flat_map(|l| sized8(l.as_bytes())).collect();
    out.push(0);
    out
}

/// Assembles a DNS record from an encoded name.
pub fn dns_record(name: &[u8], kind: u16, class: u16, data: &[u8]) -> Vec<u8> {
    let fixed = [kind.to_be_bytes(), class.to_be_bytes(), [0, 0], [1, 44]].concat();
    [name, &fixed, &sized16(data)].concat()
}

/// Assembles a DNS message. `questions` are already encoded; the other sections are
/// answers, authorities and additional records.
pub fn dns_message(flags: u16, questions: &[Vec<u8>], sections: [&[Vec<u8>]; 3]) -> Vec<u8> {
    let mut out = vec![0x12, 0x34];
    out.extend(flags.to_be_bytes());
    out.extend(be16(questions.len()));
    for section in sections {
        out.extend(be16(section.len()));
    }
    out.extend(questions.concat());
    out.extend(sections.map(<[_]>::concat).concat());
    out
}

fn question(name: &str, kind: u16) -> Vec<Vec<u8>> {
    vec![[dns_name(name), kind.to_be_bytes().to_vec(), vec![0, 1]].concat()]
}

/// Builds a TLS record.
pub fn tls_record(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind, 3, 3][..], &sized16(body)].concat()
}

fn handshake(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(body.len()).expect("handshake too long").to_be_bytes();
    tls_record(22, &[&[kind], &len[1..], body].concat())
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &sized16(body)].concat()
}

/// ClientHello record offering TLS 1.3 with a hybrid key share, as browsers do.
pub fn client_hello(host: &str) -> Vec<u8> {
    let name = [&[0][..], &sized16(host.as_bytes())].concat();
    let shares = [
        &[0x2A, 0x2A][..],
        &sized16(&[0]),
        &[0x11, 0xEC],
        &sized16(&[0x4D; 1216]),
        &[0, 0x1D],
        &sized16(&[0x58; 32]),
    ];
    let extensions = [
        extension(0, &sized16(&name)),
        extension(10, &sized16(&[0x2A, 0x2A, 0x11, 0xEC, 0, 0x1D, 0, 0x17])),
        extension(16, &sized16(&[sized8(b"h2"), sized8(b"http/1.1")].concat())),
        extension(43, &sized8(&[0x3A, 0x3A, 3, 4, 3, 3])),
        extension(51, &sized16(&shares.concat())),
    ];
    let suites = [0x1A, 0x1A, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xC0, 0x2F];
    let body = [
        &[3, 3][..],
        &[0xC1; 32],
        &sized8(&[0x5E; 32]),
        &sized16(&suites),
        &[1, 0],
        &sized16(&extensions.concat()),
    ];
    handshake(1, &body.concat())
}

/// ServerHello record choosing TLS 1.3.
pub fn server_hello() -> Vec<u8> {
    let share = [&[0, 0x1D][..], &sized16(&[0x59; 32])].concat();
    let extensions = [extension(43, &[3, 4]), extension(51, &share)].concat();
    let body =
        [&[3, 3][..], &[0x5A; 32], &sized8(&[0x5E; 32]), &[0x13, 0x01, 0], &sized16(&extensions)];
    handshake(2, &body.concat())
}

/// DHCP message with the given options, end marker excluded.
pub fn dhcp(operation: u8, options: &[(u8, &[u8])]) -> Vec<u8> {
    let mut out = vec![operation, 1, 6, 0, 0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0x80, 0];
    out.extend([0; 16]);
    out.extend([2, 0, 0, 0, 0, 1]);
    out.extend([0; 10 + 64 + 128]);
    out.extend([0x63, 0x82, 0x53, 0x63]);
    for (code, data) in options {
        out.push(*code);
        out.extend(sized8(data));
    }
    out.push(255);
    out
}

fn datagram(src: [u8; 4], dst: [u8; 4], ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let udp = udp(ports.0, ports.1, payload);
    ethernet(0x0800, &Ipv4Builder::new(17, src, dst).build_with_checksum(udp, 6))
}

fn segment(src: [u8; 4], dst: [u8; 4], ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let tcp = tcp(ports.0, ports.1, PSH_ACK, &[], payload);
    ethernet(0x0800, &Ipv4Builder::new(6, src, dst).build_with_checksum(tcp, 16))
}

fn dns_frames() -> Vec<Vec<u8>> {
    // The question starts at byte 12: its name is what 0xC00C points to.
    let same = [0xC0, 12];
    let edns = [0, 0, 41, 4, 0xD0, 0, 0, 0x80, 0, 0, 12, 0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8];
    let query = dns_message(0x0100, &question("example.com", 1), [&[], &[], &[edns.to_vec()]]);
    let answer = dns_record(&same, 1, 1, &SERVER);
    let response = dns_message(0x8180, &question("example.com", 1), [&[answer], &[], &[]]);

    // www.example.com is an alias of edge.example.com; 0xC010 points to "example.com".
    let alias = dns_record(&same, 5, 1, &[4, b'e', b'd', b'g', b'e', 0xC0, 16]);
    let mut address = vec![0x20, 0x01, 0x0D, 0xB8];
    address.extend([0; 11]);
    address.push(1);
    let target = dns_record(&dns_name("edge.example.com"), 28, 1, &address);
    let aliased =
        dns_message(0x8180, &question("www.example.com", 28), [&[alias, target], &[], &[]]);

    let params = [&[0, 1, 0, 6, 2, b'h', b'3', 2, b'h', b'2'][..], &[0, 4, 0, 4], &SERVER].concat();
    let binding = dns_record(&same, 65, 1, &[&[0, 1, 0][..], &params].concat());
    let https = dns_message(0x8180, &question("example.com", 65), [&[binding], &[], &[]]);

    let numbers = [7u32, 7200, 900, 1_209_600, 86_400].map(u32::to_be_bytes).concat();
    let soa =
        [&[2, b'n', b's', 0xC0, 20][..], &[5, b'a', b'd', b'm', b'i', b'n', 0xC0, 20], &numbers];
    let zone = dns_record(&[0xC0, 20], 6, 1, &soa.concat());
    let missing = dns_message(0x8183, &question("missing.example.com", 1), [&[], &[zone], &[]]);

    // Multicast announcement: PTR, then SRV and TXT with the cache flush bit.
    let service = dns_name("_ipp._tcp.local");
    let instance = [&sized8(b"Office Printer")[..], &[0xC0, 12]].concat();
    let printer = [&[0, 0, 0, 0, 2, 0x77][..], &dns_name("printer.local")].concat();
    // The instance name is the data of the first record.
    let pointer = [0xC0, u8::try_from(12 + service.len() + 10).expect("offset too large")];
    let mdns = dns_message(
        0x8400,
        &[],
        [
            &[dns_record(&service, 12, 1, &instance)],
            &[],
            &[
                dns_record(&pointer, 33, 0x8001, &printer),
                dns_record(&pointer, 16, 0x8001, &sized8(b"paper=A4")),
            ],
        ],
    );

    let mail = [&[0, 10][..], &dns_name("mx.example.net")].concat();
    let mail = dns_record(&same, 15, 1, &mail);
    let over_tcp = dns_message(0x8180, &question("example.com", 15), [&[mail], &[], &[]]);
    vec![
        datagram(CLIENT, GATEWAY, (53122, 53), &query),
        datagram(GATEWAY, CLIENT, (53, 53122), &response),
        datagram(GATEWAY, CLIENT, (53, 53122), &aliased),
        datagram(GATEWAY, CLIENT, (53, 53122), &https),
        datagram(GATEWAY, CLIENT, (53, 53122), &missing),
        datagram(CLIENT, [224, 0, 0, 251], (5353, 5353), &mdns),
        segment(GATEWAY, CLIENT, (53, 53122), &sized16(&over_tcp)),
    ]
}

fn dhcp_frames() -> Vec<Vec<u8>> {
    let any = [0; 4];
    let everyone = [255; 4];
    let discover = dhcp(1, &[(53, &[1]), (50, &CLIENT), (12, b"laptop"), (55, &[1, 3, 6, 15])]);
    let offer = dhcp(
        2,
        &[
            (53, &[2]),
            (54, &GATEWAY),
            (51, &86_400u32.to_be_bytes()),
            (1, &[255, 255, 255, 0]),
            (3, &GATEWAY),
            (6, &[GATEWAY, [1, 1, 1, 1]].concat()),
        ],
    );
    vec![
        datagram(any, everyone, (68, 67), &discover),
        datagram(GATEWAY, everyone, (67, 68), &offer),
    ]
}

fn http_frames() -> Vec<Vec<u8>> {
    let request = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: octetry\r\n\r\n";
    let response =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 26\r\n\r\n<p>first half,";
    vec![
        segment(CLIENT, SERVER, (53200, 80), request),
        segment(SERVER, CLIENT, (80, 53200), response),
        segment(SERVER, CLIENT, (80, 53200), b"second half"),
    ]
}

fn tls_frames() -> Vec<Vec<u8>> {
    let hello = client_hello("example.com");
    let (start, end) = hello.split_at(1000);
    let flight = [server_hello(), tls_record(20, &[1]), tls_record(23, &[0xEE; 64])].concat();
    vec![
        segment(CLIENT, SERVER, (53201, 443), start),
        segment(CLIENT, SERVER, (53201, 443), end),
        segment(SERVER, CLIENT, (443, 53201), &flight),
        segment(SERVER, CLIENT, (443, 53202), &tls_record(21, &[2, 40])),
    ]
}

fn quic_frames() -> Vec<Vec<u8>> {
    let ids = [&[8][..], &[0xD1; 8], &[4], &[0x51; 4]].concat();
    let long = |first: u8, version: u32, rest: &[u8]| {
        [&[first][..], &version.to_be_bytes(), &ids, rest].concat()
    };
    // Token length 0, then a length of 1200 on two bytes.
    let initial = long(0xC3, 1, &[&[0, 0x44, 0xB0][..], &[0xAA; 1200]].concat());
    let coalesced = [
        long(0xC3, 1, &[&[0, 0x40, 0x64][..], &[0xAA; 100]].concat()),
        long(0xE3, 1, &[&[0x40, 0x64][..], &[0xBB; 100]].concat()),
    ]
    .concat();
    let versions = long(0x80, 0, &[1u32, 0x6B33_43CF, 0x1A2A_3A4A].map(u32::to_be_bytes).concat());
    let retry = long(0xF0, 1, &[&b"retry-token"[..], &[0x7A; 16]].concat());
    vec![
        datagram(CLIENT, SERVER, (53300, 443), &initial),
        datagram(SERVER, CLIENT, (443, 53300), &versions),
        datagram(SERVER, CLIENT, (443, 53300), &retry),
        datagram(SERVER, CLIENT, (443, 53300), &coalesced),
        datagram(CLIENT, SERVER, (53300, 443), &[&[0x55][..], &[0xCC; 40]].concat()),
    ]
}

/// One frame per case of the application protocols, in the order of `applications.pcap`.
pub fn application_frames() -> Vec<Vec<u8>> {
    [dns_frames(), dhcp_frames(), http_frames(), tls_frames(), quic_frames()].concat()
}

pub(crate) fn capture() -> Vec<u8> {
    let file = Pcap::new(false, false, 262_144, 1);
    application_frames()
        .iter()
        .zip(0..)
        .fold(file, |file, (frame, index)| file.packet(1_700_000_000, index * 1000, frame))
        .finish()
}
