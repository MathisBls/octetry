//! IP defragmentation.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

use octetry_core::{Address, Timestamp};
use octetry_reassembly::{
    Datagram, Defragmenter, DropReason, DroppedDatagram, FragmentError, FragmentLimits,
    FragmentResult, FragmentSource, FragmentStatus, IpFragment, OverlapContent,
};
use std::time::Duration;

fn v4(last: u8) -> Address {
    Address::Ipv4([10, 0, 0, last].into())
}

fn v6(last: u8) -> Address {
    Address::Ipv6([last; 16].into())
}

fn fragment(number: u64, offset: u32, more: bool, payload: &[u8]) -> IpFragment<'_> {
    IpFragment {
        number,
        timestamp: Timestamp { secs: 100, nanos: 0 },
        source: v4(1),
        destination: v4(2),
        id: 7,
        protocol: 17,
        offset,
        more,
        payload,
        wire_len: u32::try_from(payload.len()).unwrap(),
        packet_len: 34 + u32::try_from(payload.len()).unwrap(),
    }
}

fn over_v6(fragment: IpFragment<'_>) -> IpFragment<'_> {
    IpFragment { source: v6(1), destination: v6(2), ..fragment }
}

fn complete(result: FragmentResult) -> Datagram {
    match result.status {
        FragmentStatus::Complete(datagram) => datagram,
        other => panic!("{other:?}"),
    }
}

fn pending(result: &FragmentResult) {
    assert_eq!(result.status, FragmentStatus::Pending);
    assert!(result.dropped.is_empty());
}

fn limits() -> FragmentLimits {
    FragmentLimits::default()
}

#[test]
fn every_order_gives_the_same_payload() {
    let parts = [(0, true, &b"AAAAAAAA"[..]), (8, true, b"BBBBBBBB"), (16, false, b"CC")];
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        for family in [|f| f, over_v6] {
            let mut defragmenter = Defragmenter::default();
            let mut push = |i: usize| {
                let (offset, more, payload) = parts[i];
                let number = 10 + u64::try_from(i).unwrap();
                defragmenter.push(&family(fragment(number, offset, more, payload)))
            };
            pending(&push(order[0]));
            pending(&push(order[1]));
            let datagram = complete(push(order[2]));
            assert_eq!(datagram.payload, b"AAAAAAAABBBBBBBBCC");
            assert_eq!((datagram.protocol, datagram.id, datagram.overlap), (17, 7, None));
            assert_eq!((datagram.traffic.packets, datagram.traffic.bytes), (3, 3 * 34 + 18));
            let source = |packet, offset, len| FragmentSource { packet, offset, len };
            assert_eq!(datagram.sources, [source(10, 0, 8), source(11, 8, 8), source(12, 16, 2)]);
            assert_eq!((defragmenter.pending(), defragmenter.memory()), (0, 0));
        }
    }
}

#[test]
fn datagrams_are_told_apart() {
    let mut defragmenter = Defragmenter::default();
    let first = fragment(1, 0, true, &[1; 8]);
    pending(&defragmenter.push(&first));
    let last = fragment(2, 8, false, &[2; 8]);
    let others = [
        IpFragment { id: 8, ..last },
        IpFragment { protocol: 6, ..last },
        IpFragment { source: v4(3), ..last },
        IpFragment { source: v4(2), destination: v4(1), ..last },
        over_v6(last),
    ];
    for other in &others {
        pending(&defragmenter.push(other));
    }
    assert_eq!(defragmenter.pending(), 6);
    complete(defragmenter.push(&last));
}

#[test]
fn ipv6_takes_the_protocol_of_the_first_fragment() {
    let mut defragmenter = Defragmenter::default();
    let last = IpFragment { protocol: 60, ..over_v6(fragment(1, 8, false, &[2; 8])) };
    pending(&defragmenter.push(&last));
    let first = IpFragment { protocol: 6, ..over_v6(fragment(2, 0, true, &[1; 8])) };
    assert_eq!(complete(defragmenter.push(&first)).protocol, 6);
}

#[test]
fn whole_packets_come_back_at_once() {
    let mut defragmenter = Defragmenter::default();
    pending(&defragmenter.push(&over_v6(fragment(1, 0, true, &[1; 8]))));
    // RFC 6946: an atomic fragment does not mix with others that have the same key.
    let datagram = complete(defragmenter.push(&over_v6(fragment(2, 0, false, b"abc"))));
    assert_eq!(datagram.payload, b"abc");
    assert_eq!(defragmenter.pending(), 1);
}

#[test]
fn ipv4_overlap_keeps_the_first_data() {
    let mut defragmenter = Defragmenter::default();
    pending(&defragmenter.push(&fragment(1, 8, true, &[b'B'; 8])));
    let result = defragmenter.push(&fragment(2, 0, true, &[b'x'; 24]));
    pending(&result);
    let overlap = result.overlap.unwrap();
    assert_eq!((overlap.offset, overlap.len, overlap.content), (8, 8, OverlapContent::Different));
    let datagram = complete(defragmenter.push(&fragment(3, 24, false, b"end")));
    assert_eq!(datagram.payload, b"xxxxxxxxBBBBBBBBxxxxxxxxend");
    assert_eq!(datagram.overlap, Some(OverlapContent::Different));
    let packets: Vec<_> = datagram.sources.iter().map(|s| (s.packet, s.offset, s.len)).collect();
    assert_eq!(packets, [(2, 0, 8), (1, 8, 8), (2, 16, 8), (3, 24, 3)]);
}

#[test]
fn ipv6_overlap_discards_the_datagram() {
    for payload in [[1; 16], [9; 16]] {
        let mut defragmenter = Defragmenter::default();
        pending(&defragmenter.push(&over_v6(fragment(1, 0, true, &[1; 8]))));
        let result = defragmenter.push(&over_v6(fragment(2, 0, true, &payload)));
        assert_eq!(result.status, FragmentStatus::Dropped);
        assert!(result.overlap.is_some());
        assert_eq!(result.dropped.len(), 1);
        assert_eq!(result.dropped[0].reason, DropReason::Overlap);
        assert_eq!(result.dropped[0].packets, [1, 2]);
        // What comes later is discarded as well, and reported once.
        let late = defragmenter.push(&over_v6(fragment(3, 16, false, &[1; 8])));
        assert_eq!(late.status, FragmentStatus::Rejected(FragmentError::Discarded));
        assert_eq!(defragmenter.memory(), 0);
        assert!(defragmenter.finish().is_empty());
    }
}

#[test]
fn exact_duplicates_are_harmless() {
    for family in [|f| f, over_v6] {
        let mut defragmenter = Defragmenter::default();
        pending(&defragmenter.push(&family(fragment(1, 0, true, &[1; 8]))));
        let result = defragmenter.push(&family(fragment(2, 0, true, &[1; 8])));
        pending(&result);
        assert_eq!(result.overlap.unwrap().content, OverlapContent::Identical);
        let datagram = complete(defragmenter.push(&family(fragment(3, 8, false, &[2; 1]))));
        assert_eq!(datagram.overlap, Some(OverlapContent::Identical));
        assert_eq!(datagram.payload.len(), 9);
    }
}

#[test]
fn invalid_fragments_are_rejected() {
    let base = fragment(1, 8, true, &[0; 8]);
    let cases = [
        (IpFragment { source: v6(1), ..base }, FragmentError::Addresses),
        (IpFragment { source: Address::Mac([0; 6]), ..base }, FragmentError::Addresses),
        (IpFragment { wire_len: 16, ..base }, FragmentError::NotCaptured),
        (IpFragment { wire_len: 0, ..base }, FragmentError::NotCaptured),
        (fragment(1, 8, true, &[]), FragmentError::Empty),
        (fragment(1, 8, true, &[0; 7]), FragmentError::Unaligned),
        // The "ping of death".
        (fragment(1, 65_528, false, &[0; 8]), FragmentError::TooLong),
        (fragment(1, u32::MAX, false, &[0; 8]), FragmentError::TooLong),
    ];
    for (fragment, error) in cases {
        let mut defragmenter = Defragmenter::default();
        let result = defragmenter.push(&fragment);
        assert_eq!(result.status, FragmentStatus::Rejected(error));
        assert_eq!(defragmenter.pending(), 0);
    }
}

#[test]
fn contradictory_ends_are_rejected() {
    let inconsistent = FragmentStatus::Rejected(FragmentError::InconsistentEnd);
    let mut defragmenter = Defragmenter::default();
    pending(&defragmenter.push(&fragment(1, 8, false, &[2; 8])));
    for (offset, more, len) in [(16, true, 8), (8, false, 4), (16, false, 8)] {
        let result = defragmenter.push(&fragment(2, offset, more, &vec![0; len]));
        assert_eq!(result.status, inconsistent);
    }
    complete(defragmenter.push(&fragment(3, 0, true, &[1; 8])));
    // The end comes after data placed beyond it.
    pending(&defragmenter.push(&fragment(4, 16, true, &[2; 8])));
    assert_eq!(defragmenter.push(&fragment(5, 8, false, &[2; 4])).status, inconsistent);
}

#[test]
fn largest_payload() {
    let mut defragmenter = Defragmenter::default();
    pending(&defragmenter.push(&fragment(1, 0, true, &[1; 65_528])));
    let datagram = complete(defragmenter.push(&fragment(2, 65_528, false, &[2; 7])));
    assert_eq!(datagram.payload.len(), 65_535);
}

#[test]
fn incomplete_datagrams_time_out() {
    let limits = FragmentLimits { timeout: Duration::from_secs(30), ..limits() };
    let mut defragmenter = Defragmenter::new(limits);
    let later = |mut fragment: IpFragment<'static>, secs: i64, nanos: u32| {
        fragment.timestamp = Timestamp { secs: 100 + secs, nanos };
        fragment
    };
    pending(&defragmenter.push(&fragment(1, 0, true, &[1; 8])));
    // Exactly the timeout is still in time.
    pending(&defragmenter.push(&later(fragment(2, 8, true, &[1; 8]), 30, 0)));
    let result = defragmenter.push(&later(fragment(3, 16, false, &[1; 8]), 30, 1));
    let expected = DroppedDatagram {
        source: v4(1),
        destination: v4(2),
        id: 7,
        reason: DropReason::Timeout,
        packets: vec![1, 2],
    };
    assert_eq!(result.dropped, [expected]);
    // The late fragment starts another datagram.
    assert_eq!(result.status, FragmentStatus::Pending);
    let left = defragmenter.finish();
    assert_eq!((left.len(), left[0].reason), (1, DropReason::Finished));
    assert_eq!((defragmenter.pending(), defragmenter.memory()), (0, 0));
}

/// One absurd timestamp delays the timeout of later datagrams, but never mixes them with others.
#[test]
fn extreme_timestamps() {
    let mut defragmenter = Defragmenter::default();
    let mut push = |number, id, secs, offset| {
        let timestamp = Timestamp { secs, nanos: u32::MAX };
        defragmenter.push(&IpFragment { timestamp, id, ..fragment(number, offset, true, &[1; 8]) })
    };
    pending(&push(1, 1, i64::MAX, 0));
    pending(&push(2, 2, i64::MIN, 0));
    pending(&push(3, 3, 0, 0));
    let result = push(4, 2, 0, 8);
    assert_eq!(result.dropped.len(), 1);
    assert_eq!(
        (result.dropped[0].reason, &result.dropped[0].packets[..]),
        (DropReason::Timeout, &[2][..])
    );
    assert_eq!(defragmenter.finish().len(), 3);
}

#[test]
fn oldest_datagram_makes_room() {
    let mut defragmenter = Defragmenter::new(FragmentLimits { max_datagrams: 2, ..limits() });
    for id in 0..2 {
        pending(&defragmenter.push(&IpFragment { id, ..fragment(1, 0, true, &[1; 8]) }));
    }
    let result = defragmenter.push(&IpFragment { id: 2, ..fragment(1, 0, true, &[1; 8]) });
    assert_eq!(result.status, FragmentStatus::Pending);
    assert_eq!((result.dropped[0].id, result.dropped[0].reason), (0, DropReason::Evicted));
    assert_eq!(defragmenter.pending(), 2);
}

#[test]
fn memory_is_bounded() {
    let max_memory = 20_000;
    let mut defragmenter = Defragmenter::new(FragmentLimits { max_memory, ..limits() });
    let mut evicted = 0;
    for id in 0..100 {
        let result = defragmenter.push(&IpFragment { id, ..fragment(1, 0, true, &[1; 1480]) });
        evicted += result.dropped.len();
        assert!(defragmenter.memory() <= max_memory);
    }
    assert!(defragmenter.pending() > 5);
    assert_eq!(evicted + defragmenter.pending(), 100);
    // Too large for the budget: refused without evicting anyone.
    let before = defragmenter.pending();
    let result = defragmenter.push(&fragment(1, 0, true, &[1; 24_000]));
    assert_eq!(result.status, FragmentStatus::Rejected(FragmentError::MemoryLimit));
    assert_eq!(defragmenter.pending(), before);
}

#[test]
fn fragments_per_datagram_are_bounded() {
    let mut defragmenter = Defragmenter::new(FragmentLimits { max_fragments: 3, ..limits() });
    pending(&defragmenter.push(&fragment(1, 0, true, &[1; 8])));
    pending(&defragmenter.push(&fragment(2, 0, true, &[1; 8])));
    let result = defragmenter.push(&fragment(3, 0, true, &[1; 8]));
    assert_eq!(result.status, FragmentStatus::Dropped);
    assert_eq!(result.dropped[0].reason, DropReason::TooManyFragments);
    assert_eq!(defragmenter.memory(), 0);
}
