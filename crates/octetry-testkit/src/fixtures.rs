use crate::{Ipv4Builder, Pcap, Pcapng, ethernet, tcp, udp};

const CLIENT: [u8; 4] = [192, 168, 1, 10];
const RESOLVER: [u8; 4] = [1, 1, 1, 1];
const SERVER: [u8; 4] = [93, 184, 216, 34];
const IPV4: u16 = 0x0800;
const START: u32 = 1_700_000_000;

/// MSS, SACK permitted, window scale and padding.
const SYN_OPTIONS: [u8; 12] = [2, 4, 5, 0xb4, 1, 1, 4, 2, 1, 3, 3, 7];

fn dns_name() -> Vec<u8> {
    [&[7][..], b"fixture", &[6], b"octets", &[0]].concat()
}

fn dns_query() -> Vec<u8> {
    let header = [0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    [&header[..], &dns_name(), &[0, 16, 0, 1]].concat()
}

/// TXT answer, sized to give a 142-byte frame.
fn dns_response() -> Vec<u8> {
    let header = [0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
    let answer = [0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, 56, 55];
    [&header[..], &dns_name(), &[0, 16, 0, 1], &answer, &[b'x'; 55]].concat()
}

fn udp_frame(src: [u8; 4], dst: [u8; 4], ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let datagram = udp(ports.0, ports.1, payload);
    ethernet(IPV4, &Ipv4Builder::new(17, src, dst).build_with_checksum(datagram, 6))
}

fn tcp_frame(src: [u8; 4], dst: [u8; 4], segment: Vec<u8>) -> Vec<u8> {
    ethernet(IPV4, &Ipv4Builder::new(6, src, dst).build_with_checksum(segment, 16))
}

fn query() -> Vec<u8> {
    udp_frame(CLIENT, RESOLVER, (53122, 53), &dns_query())
}

fn syn() -> Vec<u8> {
    tcp_frame(CLIENT, SERVER, tcp(53123, 443, 0x02, &SYN_OPTIONS, &[]))
}

fn conversation() -> [(u32, Vec<u8>); 6] {
    let response = udp_frame(RESOLVER, CLIENT, (53, 53122), &dns_response());
    let syn_ack = tcp_frame(SERVER, CLIENT, tcp(443, 53123, 0x12, &SYN_OPTIONS, &[]));
    let ack = tcp_frame(CLIENT, SERVER, tcp(53123, 443, 0x10, &[], &[]));
    let data = tcp_frame(CLIENT, SERVER, tcp(53123, 443, 0x18, &[], b"octetry"));
    [(0, query()), (3421, response), (14820, syn()), (26107, syn_ack), (26190, ack), (26544, data)]
}

fn capture(big_endian: bool, nanos: bool) -> Vec<u8> {
    let scale = if nanos { 1000 } else { 1 };
    let file = Pcap::new(big_endian, nanos, 262_144, 1);
    conversation()
        .iter()
        .fold(file, |file, (at, frame)| file.packet(START, at * scale, frame))
        .finish()
}

fn malformed() -> Vec<u8> {
    let patch = |mut frame: Vec<u8>, offset: usize, value: u8| {
        frame[offset] = value;
        frame
    };
    // Offsets: 14 is the IPv4 version and IHL, 17 the low byte of the total length,
    // 25 that of the header checksum, 39 that of the UDP length, 46 the TCP data offset.
    let checksum = syn()[25] ^ 0xFF;
    [
        patch(query(), 14, 0x65),
        patch(query(), 14, 0x44),
        patch(query(), 17, 0xFF),
        patch(query(), 39, 4),
        patch(syn(), 46, 0x30),
        patch(syn(), 25, checksum),
        ethernet(IPV4, &[])[..10].to_vec(),
        syn(),
    ]
    .iter()
    .fold(Pcap::new(false, false, 262_144, 1), |file, frame| file.packet(START, 0, frame))
    .finish()
}

fn snaplen() -> Vec<u8> {
    let frames = [query(), syn()];
    // 40 bytes cut inside the transport header, 30 inside the IPv4 header.
    let mut file = Pcap::new(false, false, 60, 1);
    for (frame, keep) in [(&frames[0], 60), (&frames[1], 40), (&frames[1], 30), (&frames[1], 10)] {
        let len = u32::try_from(frame.len()).expect("frame too long");
        let kept = u32::try_from(keep).expect("cut too long");
        file = file.record(START, 0, kept, len, &frame[..keep]);
    }
    file.finish()
}

fn fragments() -> Vec<u8> {
    let datagram = udp(4000, 5000, &[0x5A; 1000]);
    let mut first = Ipv4Builder::new(17, CLIENT, SERVER);
    first.fragment = 0x2000;
    let mut last = first.clone();
    last.fragment = 63;
    Pcap::new(false, false, 262_144, 1)
        .packet(START, 0, &ethernet(IPV4, &first.build(&datagram[..504])))
        .packet(START, 10, &ethernet(IPV4, &last.build(&datagram[504..])))
        .finish()
}

/// A link type reserved for private use: it will never be supported.
const PRIVATE_LINK_TYPE: u32 = 147;

fn big_endian_pcapng() -> Vec<u8> {
    let file = Pcapng::new(true).interface(1, 262_144, &[(2, b"eth0")]);
    conversation()
        .iter()
        .fold(file, |file, (at, frame)| {
            file.packet(0, u64::from(START) * 1_000_000 + u64::from(*at), frame)
        })
        .finish()
}

/// Ethernet in nanoseconds, then raw IP in units of 2^-20 seconds with an offset.
fn interfaces() -> Vec<u8> {
    let start = u64::from(START);
    let offset = i64::from(START).to_le_bytes();
    let raw_ip = |frame: Vec<u8>| frame[14..].to_vec();
    Pcapng::new(false)
        .interface(1, 262_144, &[(2, b"eth0"), (9, &[9])])
        .interface(101, 0, &[(2, b"tun0"), (9, &[0x80 | 20]), (14, &offset)])
        .packet(0, start * 1_000_000_000 + 1, &query())
        // A name resolution block, to be skipped.
        .block(4, &[0; 4])
        .packet(1, 1 << 19, &raw_ip(query()))
        .packet(1, 1 << 20, &raw_ip(syn()))
        .packet(0, (start + 2) * 1_000_000_000, &syn())
        .finish()
}

/// Every fixture, as (file name, contents). `cargo run -p octetry-testkit
/// --example write_fixtures` writes them to `fixtures/`.
pub fn fixtures() -> Vec<(&'static str, Vec<u8>)> {
    let sample = capture(false, false);
    let cut = sample[..sample.len() - 20].to_vec();
    let private = Pcap::new(false, false, 262_144, PRIVATE_LINK_TYPE);
    let unsupported = private.packet(START, 0, &syn()[14..]).finish();
    let mut files = vec![
        ("sample.pcap", sample),
        ("big_endian.pcap", capture(true, false)),
        ("nanoseconds.pcap", capture(false, true)),
        ("big_endian_nanoseconds.pcap", capture(true, true)),
        ("malformed.pcap", malformed()),
        ("snaplen.pcap", snaplen()),
        ("fragments.pcap", fragments()),
        ("unsupported_link_type.pcap", unsupported),
        ("cut_file.pcap", cut),
        ("big_endian.pcapng", big_endian_pcapng()),
        ("interfaces.pcapng", interfaces()),
        ("demo.pcap", crate::demo::capture()),
        ("https.pcap", crate::demo::https().0),
        ("applications.pcap", crate::applications::capture()),
    ];
    files.extend(crate::network::fixtures());
    files
}

/// Key log that decrypts `https.pcap`, as (file name, contents).
pub fn https_keys() -> (&'static str, Vec<u8>) {
    ("https-keys.txt", crate::demo::https().1)
}
