//! Comparison with naive models that remember every byte, and invariants under tight limits.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

use octetry_core::{Address, Timestamp};
use octetry_reassembly::{
    ConversationId, ConversationLimits, ConversationTable, Defragmenter, Direction, DropReason,
    Endpoint, FragmentLimits, FragmentStatus, IpFragment, Observation, OverlapContent, PacketInfo,
    StreamEventKind, TcpFlags, TcpHeader, TcpLimits, TcpReassembler, TcpSegment, Traffic,
    Transport,
};
use proptest::{collection::vec, prelude::*};
use std::{collections::HashMap, time::Duration};

const NOW: Timestamp = Timestamp { secs: 0, nanos: 0 };

/// What a model knows of a byte: its value and its packet, or that the capture lacks it.
type Byte = (Option<u8>, u64);

/// Stores the bytes that are not known yet. True if a known one differs.
fn first_wins(model: &mut Vec<Option<Byte>>, offset: usize, bytes: &[Option<u8>], n: u64) -> bool {
    let mut conflict = false;
    for (i, &byte) in (offset..).zip(bytes) {
        if model.len() <= i {
            model.resize(i + 1, None);
        }
        match model[i] {
            None => model[i] = Some((byte, n)),
            Some((Some(old), _)) => conflict |= byte.is_some_and(|new| new != old),
            Some((None, _)) => {}
        }
    }
    conflict
}

#[derive(Debug, Clone)]
struct Part {
    offset: usize,
    data: Vec<u8>,
    /// Bytes that the capture lacks at the end.
    lost: usize,
}

/// Two byte values only, so that overlaps agree now and then.
fn parts(max_lost: usize) -> impl Strategy<Value = Vec<Part>> {
    let part = (0..120usize, vec(0..2u8, 0..30), 0..=max_lost)
        .prop_map(|(offset, data, lost)| Part { offset, data, lost });
    vec(part, 0..25)
}

fn sequence() -> impl Strategy<Value = u32> {
    prop_oneof![any::<u32>(), (0..200u32).prop_map(|n| u32::MAX - n)]
}

fn size(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}

fn config() -> ProptestConfig {
    let default = ProptestConfig::default();
    ProptestConfig { cases: default.cases.max(2000), ..default }
}

/// Any byte can be deduced from its sequence number.
fn honest(seq: u32) -> u8 {
    seq.wrapping_mul(0x9E37_79B1).to_be_bytes()[0]
}

#[derive(Debug, Clone)]
struct Step {
    stream: u32,
    reverse: bool,
    seq: u32,
    ack: u32,
    flags: u16,
    len: u32,
    lost: u32,
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
    let flags = prop_oneof![6 => Just(0x10u16), 1 => any::<u16>()];
    let seq = prop_oneof![9 => (0..3000u32).prop_map(|n| n.wrapping_sub(1500)), 1 => any::<u32>()];
    let lost = prop_oneof![5 => Just(0u32), 1 => 0..50u32, 1 => any::<u32>()];
    let step = (0..5u32, any::<bool>(), (seq.clone(), seq), flags, 0..200u32, lost).prop_map(
        |(stream, reverse, (seq, ack), flags, len, lost)| Step {
            stream,
            reverse,
            seq,
            ack,
            flags,
            len,
            lost,
        },
    );
    vec(step, 0..120)
}

proptest! {
    #![proptest_config(config())]

    #[test]
    fn tcp_matches_the_naive_model(first in sequence(), parts in parts(3), exact in any::<bool>()) {
        let mut reassembler = TcpReassembler::default();
        let mut model = Vec::new();
        let mut conflicts = Vec::new();
        let mut reported = Vec::new();
        let mut output: Vec<Option<Byte>> = Vec::new();
        let mut sink = |event: octetry_reassembly::StreamEvent<'_>| match event.kind {
            StreamEventKind::Data(chunk) => {
                assert_eq!(chunk.offset, size(output.len()));
                output.extend(chunk.data.iter().map(|&byte| Some((Some(byte), chunk.packet))));
            }
            StreamEventKind::Gap { offset, len, .. } => {
                assert_eq!(offset, size(output.len()));
                output.extend((0..len).map(|_| None));
            }
            StreamEventKind::Overlap { packet, overlap }
                if overlap.content == OverlapContent::Different => reported.push(packet),
            StreamEventKind::KeepAlive { packet } => reported.push(packet),
            StreamEventKind::Overlap { overlap, .. } => {
                assert!(overlap.len > 0);
                // Nothing was forgotten, so every byte can be compared.
                assert!(!exact || overlap.content == OverlapContent::Identical);
            }
            StreamEventKind::Started { syn: true } => {}
            other => panic!("{other:?}"),
        };
        let segment = |number, seq, flags, payload, wire_len| TcpSegment {
            number,
            timestamp: NOW,
            header: TcpHeader { seq, ack: 0, flags },
            payload,
            wire_len,
        };
        let (id, way) = (ConversationId(0), Direction::AToB);
        let syn = segment(0, first.wrapping_sub(1), TcpFlags::SYN, &[], 0);
        reassembler.push(id, way, &syn, &mut sink);
        for (part, number) in parts.iter().zip(1..) {
            let lost = if exact { 0 } else { part.lost };
            let seq = first.wrapping_add(u32::try_from(part.offset).unwrap());
            let wire_len = u32::try_from(part.data.len() + lost).unwrap();
            let segment = segment(number, seq, TcpFlags::ACK, &part.data, wire_len);
            reassembler.push(id, way, &segment, &mut sink);
            let mut bytes: Vec<_> = part.data.iter().copied().map(Some).collect();
            bytes.resize(bytes.len() + lost, None);
            if first_wins(&mut model, part.offset, &bytes, number) {
                conflicts.push(number);
            }
        }
        reassembler.finish(&mut sink);
        // Bytes that the capture lacks end up as gaps, like those never seen.
        let expected: Vec<_> = model.iter().map(|byte| byte.filter(|(b, _)| b.is_some())).collect();
        prop_assert_eq!(output, expected);
        reported.dedup();
        if exact {
            prop_assert_eq!(reported, conflicts);
        } else {
            // History is lost at a gap: some conflicts become "unknown", none is invented.
            prop_assert!(reported.iter().all(|packet| conflicts.contains(packet)));
        }
    }

    #[test]
    fn tcp_invariants_hold_under_any_limits(
        steps in steps(),
        max_streams in 0..6usize,
        max_pending in 0..2000usize,
        history in 0..300usize,
        max_memory in 0..4000usize,
    ) {
        let limits = TcpLimits { max_streams, max_pending, history, max_memory };
        let mut reassembler = TcpReassembler::new(limits);
        // First sequence number, next offset.
        let mut streams: HashMap<_, (u32, u64)> = HashMap::new();
        for (step, number) in steps.iter().zip(0..) {
            let flags = TcpFlags(step.flags);
            let first = step.seq.wrapping_add(flags.contains(TcpFlags::SYN).into());
            let payload: Vec<_> = (0..step.len).map(|i| honest(first.wrapping_add(i))).collect();
            let segment = TcpSegment {
                number,
                timestamp: NOW,
                header: TcpHeader { seq: step.seq, ack: step.ack, flags },
                payload: &payload,
                wire_len: step.len.saturating_add(step.lost),
            };
            let direction = if step.reverse { Direction::BToA } else { Direction::AToB };
            let current = (ConversationId(step.stream), direction);
            reassembler.push(current.0, direction, &segment, &mut |event| {
                let key = (event.conversation, event.direction);
                match event.kind {
                    StreamEventKind::Started { .. } => {
                        // A SYN-ACK also starts the other direction, at its `ack`.
                        let start = if key == current { first } else { step.ack };
                        let replaced = streams.insert(key, (start, 0));
                        assert!(replaced.is_none_or(|(_, next)| next == 0));
                    }
                    StreamEventKind::Abandoned => assert!(streams.remove(&key).is_some()),
                    StreamEventKind::Data(chunk) => {
                        let (start, next) = streams.get_mut(&key).unwrap();
                        assert_eq!(chunk.offset, *next);
                        assert!(!chunk.data.is_empty());
                        let low = u32::try_from(chunk.offset & 0xFFFF_FFFF).unwrap();
                        let at = start.wrapping_add(low);
                        let mut bytes = chunk.data.iter().zip(0..);
                        assert!(bytes.all(|(&byte, i)| byte == honest(at.wrapping_add(i))));
                        *next += size(chunk.data.len());
                    }
                    StreamEventKind::Gap { offset, len, .. } => {
                        let (_, next) = streams.get_mut(&key).unwrap();
                        assert_eq!(offset, *next);
                        assert!(len > 0);
                        *next += len;
                    }
                    StreamEventKind::Overlap { overlap, .. } => {
                        // Every sender is honest.
                        assert_ne!(overlap.content, OverlapContent::Different);
                    }
                    _ => {}
                }
            });
            prop_assert!(reassembler.memory() <= max_memory);
            prop_assert!(reassembler.streams() <= max_streams.max(1));
        }
        reassembler.finish(&mut |_| {});
        prop_assert_eq!((reassembler.memory(), reassembler.streams()), (0, 0));
    }

    #[test]
    fn ipv4_matches_the_naive_model(
        parts in vec((0..12u32, 1..5usize, any::<u8>()), 0..12),
        // Two fragments at least: a whole packet does not mix with fragments.
        end in 9..100usize,
        seed in any::<u64>(),
    ) {
        // Random fragments first, then what is needed to complete the datagram, shuffled.
        let mut fragments: Vec<(u32, bool, Vec<u8>)> = parts
            .into_iter()
            .map(|(offset, len, fill)| (offset * 8, true, vec![fill % 2; len * 8]))
            .filter(|(offset, _, data)| usize::try_from(*offset).unwrap() + data.len() <= end)
            .collect();
        for start in (0..end).step_by(8) {
            let stop = end.min(start + 8);
            let offset = u32::try_from(start).unwrap();
            fragments.push((offset, stop < end, vec![1; stop - start]));
        }
        let mut state = seed;
        for i in (1..fragments.len()).rev() {
            state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            fragments.swap(i, usize::try_from((state >> 33) % size(i + 1)).unwrap());
        }
        let mut defragmenter = Defragmenter::default();
        let mut model = Vec::new();
        let mut conflict = false;
        for ((offset, more, payload), number) in fragments.iter().zip(1..) {
            let bytes: Vec<_> = payload.iter().copied().map(Some).collect();
            conflict |= first_wins(&mut model, usize::try_from(*offset).unwrap(), &bytes, number);
            let result = defragmenter.push(&fragment(number, 0, *offset, *more, payload));
            let complete = model.len() == end && model.iter().all(Option::is_some)
                && fragments[..usize::try_from(number).unwrap()].iter().any(|f| !f.1);
            let FragmentStatus::Complete(datagram) = result.status else {
                prop_assert!(!complete);
                prop_assert_eq!(result.status, FragmentStatus::Pending);
                continue;
            };
            prop_assert!(complete);
            let origins = datagram.sources.iter().flat_map(|source| {
                vec![source.packet; usize::try_from(source.len).unwrap()]
            });
            let output: Vec<_> = datagram.payload.iter().map(|&b| Some(b)).zip(origins).map(Some).collect();
            prop_assert_eq!(output, model);
            prop_assert_eq!(datagram.overlap == Some(OverlapContent::Different), conflict);
            return Ok(());
        }
        prop_assert!(false, "never completed");
    }

    #[test]
    fn ip_invariants_hold_under_any_limits(
        parts in vec((0..6u32, 0..10u32, 0..40usize, any::<bool>(), -5..5i64, any::<bool>()), 0..80),
        max_datagrams in 0..5usize,
        max_fragments in 0..6usize,
        max_memory in 0..2000usize,
        timeout in 0..5u64,
    ) {
        let timeout = Duration::from_secs(timeout);
        let limits = FragmentLimits { max_datagrams, max_fragments, max_memory, timeout };
        let mut defragmenter = Defragmenter::new(limits);
        // Each packet kept is either in a result or dropped, exactly once.
        let mut kept: Vec<u64> = Vec::new();
        let mut dropped: Vec<u64> = Vec::new();
        for ((id, offset, len, more, secs, v6), number) in parts.into_iter().zip(1..) {
            let payload = vec![7; if more { len / 8 * 8 } else { len }];
            let mut fragment = fragment(number, id, offset * 8, more, &payload);
            fragment.timestamp.secs = secs;
            if v6 {
                fragment.source = Address::Ipv6([1; 16].into());
                fragment.destination = Address::Ipv6([2; 16].into());
            }
            let result = defragmenter.push(&fragment);
            dropped.extend(result.dropped.iter().flat_map(|datagram| &datagram.packets));
            match result.status {
                FragmentStatus::Pending => kept.push(number),
                FragmentStatus::Dropped => {
                    kept.push(number);
                    prop_assert!(dropped.contains(&number));
                }
                FragmentStatus::Complete(datagram) => {
                    let total: u32 = datagram.sources.iter().map(|source| source.len).sum();
                    prop_assert_eq!(size(datagram.payload.len()), u64::from(total));
                }
                FragmentStatus::Rejected(_) => {}
            }
            prop_assert!(defragmenter.memory() <= max_memory);
            prop_assert!(defragmenter.pending() <= max_datagrams);
        }
        for datagram in defragmenter.finish() {
            prop_assert_eq!(datagram.reason, DropReason::Finished);
            dropped.extend(datagram.packets);
        }
        prop_assert_eq!((defragmenter.memory(), defragmenter.pending()), (0, 0));
        let count = dropped.len();
        dropped.sort_unstable();
        dropped.dedup();
        prop_assert_eq!(dropped.len(), count);
        prop_assert!(dropped.iter().all(|packet| kept.contains(packet)));
    }

    #[test]
    fn conversations_lose_no_packet(
        packets in vec((0..4u8, 0..4u8, any::<bool>(), any::<u16>(), 0..3u32, 0..100u32), 0..100),
        max_conversations in 0..8u32,
    ) {
        let mut table = ConversationTable::new(ConversationLimits { max_conversations });
        let (mut count, mut total) = (0, 0);
        for (from, to, is_tcp, flags, seq, bytes) in packets {
            let host = |last| Endpoint { address: Address::Ipv4([10, 0, 0, last].into()), port: 1 };
            let header = TcpHeader { seq, ack: seq, flags: TcpFlags(flags) };
            let packet = PacketInfo {
                number: count,
                timestamp: NOW,
                source: host(from),
                destination: host(to),
                transport: if is_tcp { Transport::TCP } else { Transport::UDP },
                traffic: Traffic::packet(bytes),
                tcp: is_tcp.then_some(header),
            };
            if let Observation::Tracked { id, direction, .. } = table.observe(&packet) {
                let conversation = table.get(id).unwrap();
                prop_assert_eq!(conversation.sender(direction), packet.source);
                prop_assert_eq!(conversation.sender(direction.reverse()), packet.destination);
                prop_assert_eq!(conversation.transport, packet.transport);
            }
            count += 1;
            total += u64::from(bytes);
        }
        prop_assert!(size(table.conversations().len()) <= max_conversations.into());
        let mut seen = table.untracked();
        for conversation in table.conversations() {
            for traffic in [conversation.a_to_b, conversation.b_to_a] {
                seen.packets += traffic.packets;
                seen.bytes += traffic.bytes;
            }
        }
        prop_assert_eq!((seen.packets, seen.bytes), (count, total));
    }
}

fn fragment(number: u64, id: u32, offset: u32, more: bool, payload: &[u8]) -> IpFragment<'_> {
    IpFragment {
        number,
        timestamp: NOW,
        source: Address::Ipv4([10, 0, 0, 1].into()),
        destination: Address::Ipv4([10, 0, 0, 2].into()),
        id,
        protocol: 17,
        offset,
        more,
        payload,
        wire_len: u32::try_from(payload.len()).unwrap(),
        packet_len: 34,
    }
}
