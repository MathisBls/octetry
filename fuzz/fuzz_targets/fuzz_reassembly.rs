#![no_main]
//! Drives the three trackers with segments and fragments read from the input, under tight
//! limits, and checks the bounds and the continuity of each stream.

use octetry_core::{Address, Timestamp};
use octetry_reassembly::{
    ConversationLimits, ConversationTable, Defragmenter, Endpoint, FragmentLimits, IpFragment,
    Observation, PacketInfo, StreamEvent, StreamEventKind, TcpFlags, TcpHeader, TcpLimits,
    TcpReassembler, TcpSegment, Traffic, Transport,
};
use std::{collections::HashMap, time::Duration};

const MAX_MEMORY: usize = 4096;

fn address(last: u8, v6: bool) -> Address {
    if v6 { Address::Ipv6([last; 16].into()) } else { Address::Ipv4([last; 4].into()) }
}

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let mut table = ConversationTable::new(ConversationLimits { max_conversations: 6 });
    let mut fragments = Defragmenter::new(FragmentLimits {
        max_datagrams: 4,
        max_fragments: 8,
        max_memory: MAX_MEMORY,
        timeout: Duration::from_secs(20),
    });
    let mut streams = TcpReassembler::new(TcpLimits {
        max_streams: 4,
        max_pending: 1024,
        history: 64,
        max_memory: MAX_MEMORY,
    });
    let mut offsets: HashMap<_, u64> = HashMap::new();
    let mut check = |event: StreamEvent<'_>| {
        let key = (event.conversation, event.direction);
        let (offset, len) = match event.kind {
            StreamEventKind::Started { .. } => {
                // Again only if a SYN replaces another one before any data.
                assert!(offsets.insert(key, 0).is_none_or(|next| next == 0));
                return;
            }
            StreamEventKind::Abandoned => {
                assert!(offsets.remove(&key).is_some());
                return;
            }
            StreamEventKind::Data(chunk) => (chunk.offset, chunk.data.len() as u64),
            StreamEventKind::Gap { offset, len, .. } => (offset, len),
            _ => return,
        };
        let next = offsets.get_mut(&key).expect("stream not started");
        assert!(offset == *next && len > 0);
        *next += len;
    };

    let mut rest = data;
    let mut number = 0;
    // Operation, hosts, flags, position (4), payload length, bytes lost, time.
    while let Some((&[op, hosts, flags, a, b, c, d, len, lost, time], tail)) =
        rest.split_first_chunk::<10>()
    {
        let (payload, tail) = tail.split_at(usize::from(len).min(tail.len()));
        rest = tail;
        number += 1;
        let timestamp = Timestamp { secs: i64::from(time), nanos: 0 };
        let position = u32::from_be_bytes([a, b, c, d]);
        let (source, destination) = (hosts & 3, hosts >> 2 & 3);
        let v6 = op & 2 != 0;
        let wire_len = payload.len() as u32 + u32::from(lost);
        if op & 1 == 0 {
            let fragment = IpFragment {
                number,
                timestamp,
                source: address(source, v6),
                destination: address(destination, v6),
                id: u32::from(hosts >> 4 & 1),
                protocol: flags >> 4,
                offset: position & 0xFFF8,
                more: flags & 1 != 0,
                payload,
                wire_len,
                packet_len: wire_len,
            };
            let _ = fragments.push(&fragment);
            assert!(fragments.memory() <= MAX_MEMORY && fragments.pending() <= 4);
        } else {
            let header =
                TcpHeader { seq: position, ack: position, flags: TcpFlags(flags.into()) };
            let packet = PacketInfo {
                number,
                timestamp,
                source: Endpoint { address: address(source, v6), port: 1 },
                destination: Endpoint { address: address(destination, v6), port: 1 },
                transport: Transport::TCP,
                traffic: Traffic::packet(wire_len),
                tcp: Some(header),
            };
            let Observation::Tracked { id, direction, .. } = table.observe(&packet) else {
                continue;
            };
            let segment = TcpSegment { number, timestamp, header, payload, wire_len };
            streams.push(id, direction, &segment, &mut check);
            assert!(streams.memory() <= MAX_MEMORY && streams.streams() <= 4);
        }
    }
    streams.finish(&mut check);
    assert_eq!(streams.memory(), 0);
    let _ = fragments.finish();
    assert_eq!(fragments.memory(), 0);
});
