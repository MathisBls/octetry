//! Follows a TCP stream, from frames to text: `cargo run -p octetry-reassembly --example
//! follow_stream`. The frames are built here, out of order.
#![allow(clippy::indexing_slicing, reason = "offsets of a frame built here")]

mod adapter;

use adapter::Input;
use octetry_core::{Detail, Dissection, Engine, ResourceLimits};
use octetry_protocols::default_registry;
use octetry_reassembly::{
    ConversationTable, Defragmenter, FragmentStatus, Observation, PacketInfo, Recorded,
    StreamRecorder, TcpReassembler, TcpSegment,
};
use octetry_testkit::{Ipv4Builder, ethernet, packet, tcp};

const CLIENT: [u8; 4] = [192, 168, 1, 10];
const SERVER: [u8; 4] = [93, 184, 216, 34];

fn frame(from_client: bool, seq: u32, flags: u16, payload: &[u8]) -> Vec<u8> {
    let (src, dst, ports) =
        if from_client { (CLIENT, SERVER, (53123, 80)) } else { (SERVER, CLIENT, (80, 53123)) };
    let mut segment = tcp(ports.0, ports.1, flags, &[], payload);
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    ethernet(0x0800, &Ipv4Builder::new(6, src, dst).build_with_checksum(segment, 16))
}

/// The three steps every packet goes through.
#[derive(Default)]
struct Tracker {
    fragments: Defragmenter,
    conversations: ConversationTable,
    streams: TcpReassembler,
}

impl Tracker {
    fn tcp(&mut self, info: &PacketInfo, segment: &TcpSegment<'_>, out: &mut StreamRecorder) {
        if let Observation::Tracked { id, direction, .. } = self.conversations.observe(info) {
            self.streams.push(id, direction, segment, &mut |event| out.record(&event));
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let frames = [
        frame(true, 99, 0x02, b""),
        frame(false, 499, 0x12, b""),
        frame(true, 100, 0x18, b"GET / HTTP/1.1\r\n\r\n"),
        frame(false, 517, 0x18, b"hello"),
        frame(false, 500, 0x18, b"HTTP/1.1 200 OK\r\n"),
    ];
    let engine = Engine::new(default_registry()?, ResourceLimits::default());
    let datagrams = adapter::datagram_engine()?;
    let mut tracker = Tracker::default();
    // One conversation here; otherwise, keep one recorder for the conversation to follow.
    let mut recorder = StreamRecorder::new(1 << 20);

    for (frame, number) in frames.iter().zip(1..) {
        let mut captured = packet(frame, u32::try_from(frame.len())?, 1);
        captured.metadata.number = number;
        let mut out = Dissection::default();
        let view = engine.dissect(captured, Detail::Fields, &mut out);
        match adapter::input(captured, view) {
            Some(Input::Tcp(info, segment)) => tracker.tcp(&info, &segment, &mut recorder),
            Some(Input::Other(info)) => {
                tracker.conversations.observe(&info);
            }
            Some(Input::Fragment(fragment)) => {
                // `status`, `overlap` and `dropped` are worth showing to the user.
                let result = tracker.fragments.push(&fragment);
                let FragmentStatus::Complete(datagram) = result.status else { continue };
                match adapter::datagram_input(&datagrams, &datagram, captured.metadata) {
                    Some(Input::Tcp(info, segment)) => tracker.tcp(&info, &segment, &mut recorder),
                    Some(Input::Other(info)) => {
                        tracker.conversations.observe(&info);
                    }
                    _ => {}
                }
            }
            None => {}
        }
    }
    tracker.streams.finish(&mut |event| recorder.record(&event));

    for item in recorder.items() {
        match item {
            Recorded::Data { direction, data, packet, .. } => {
                println!("{direction:?} #{packet}: {:?}", String::from_utf8_lossy(data));
            }
            Recorded::Gap { direction, len, reason, .. } => {
                println!("{direction:?}: {len} bytes missing ({reason:?})");
            }
        }
    }
    Ok(())
}
