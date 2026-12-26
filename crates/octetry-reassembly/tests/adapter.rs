//! From captured frames to reassembled data, through the dissectors.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

#[path = "../examples/adapter/mod.rs"]
mod adapter;

use adapter::Input;
use octetry_core::{Address, Detail, Dissection, Engine, ResourceLimits};
use octetry_protocols::default_registry;
use octetry_reassembly::{Defragmenter, Endpoint, FragmentStatus, TcpFlags, Transport};
use octetry_testkit::{Ipv4Builder, ethernet, packet, tcp, udp};

const CLIENT: [u8; 4] = [192, 168, 1, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];

/// Reads a frame of which `captured` bytes were kept.
fn read<R>(frame: &[u8], captured: usize, check: impl FnOnce(Option<Input<'_>>) -> R) -> R {
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let len = u32::try_from(frame.len()).unwrap();
    let packet = packet(&frame[..captured], len, 1);
    let mut out = Dissection::default();
    let view = engine.dissect(packet, Detail::Fields, &mut out);
    check(adapter::input(packet, view))
}

fn endpoint(address: [u8; 4], port: u16) -> Endpoint {
    Endpoint { address: Address::Ipv4(address.into()), port }
}

#[test]
fn tcp_segment_without_padding() {
    let segment = tcp(53123, 443, 0x18, &[1; 4], b"abc");
    let mut frame = ethernet(0x0800, &Ipv4Builder::new(6, CLIENT, SERVER).build(&segment));
    let end = frame.len();
    frame.resize(end + 6, 0xEE);
    read(&frame, frame.len(), |input| {
        let Some(Input::Tcp(info, segment)) = input else { panic!("{input:?}") };
        assert_eq!(info.source, endpoint(CLIENT, 53123));
        assert_eq!(info.destination, endpoint(SERVER, 443));
        assert_eq!(info.transport, Transport::TCP);
        assert_eq!(info.traffic.bytes, u64::try_from(end + 6).unwrap());
        assert_eq!(info.tcp, Some(segment.header));
        assert_eq!((segment.header.seq, segment.header.ack), (1000, 2000));
        assert_eq!(segment.header.flags, TcpFlags(0x18));
        assert_eq!((segment.payload, segment.wire_len), (&b"abc"[..], 3));
    });
    // Payload cut by the capture, then the header itself.
    read(&frame, end - 2, |input| {
        let Some(Input::Tcp(_, segment)) = input else { panic!("{input:?}") };
        assert_eq!((segment.payload, segment.wire_len), (&b"a"[..], 3));
    });
    read(&frame, 14 + 20 + 16, |input| assert!(matches!(input, Some(Input::Other(_)))));
    read(&frame, 14 + 20 + 2, |input| assert!(input.is_none()));
}

#[test]
fn fragments_become_a_datagram() {
    let datagram = udp(4000, 5000, &[0x5A; 1000]);
    let mut ip = Ipv4Builder::new(17, CLIENT, SERVER);
    ip.fragment = 0x2000;
    let first = ethernet(0x0800, &ip.build(&datagram[..504]));
    ip.fragment = 63;
    let last = ethernet(0x0800, &ip.build(&datagram[504..]));

    let mut defragmenter = Defragmenter::default();
    let mut push = |frame: &[u8]| {
        read(frame, frame.len(), |input| {
            let Some(Input::Fragment(fragment)) = input else { panic!("{input:?}") };
            assert_eq!(fragment.id, 0x1234);
            defragmenter.push(&fragment).status
        })
    };
    assert_eq!(push(&first), FragmentStatus::Pending);
    let FragmentStatus::Complete(rebuilt) = push(&last) else { panic!("incomplete") };
    assert_eq!(rebuilt.payload, datagram);

    let engine = adapter::datagram_engine().unwrap();
    let metadata = packet(&last, 0, 1).metadata;
    let input = adapter::datagram_input(&engine, &rebuilt, metadata);
    let Some(Input::Other(info)) = input else { panic!("{input:?}") };
    assert_eq!(info.source, endpoint(CLIENT, 4000));
    assert_eq!(info.destination, endpoint(SERVER, 5000));
    assert_eq!((info.transport, info.traffic.bytes), (Transport::UDP, 1008));
}
