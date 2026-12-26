use crate::{
    capture::Wait,
    ffi::fake::{self, FakeDevice, Read, Script},
    interface::interfaces_with,
    *,
};
use octetry_core::{LinkType, Timestamp};
use std::{
    thread,
    time::{Duration, Instant},
};

fn open(script: Script, options: &Options) -> Result<Capture, CaptureError> {
    Capture::open_with(fake::api(script), Wait::Library, "eth0", options)
}

fn packet(secs: i32, fraction: i32, data: &[u8], len: u32) -> Read {
    Read::Packet { secs, fraction, data: data.to_vec(), len }
}

fn reads(reads: impl IntoIterator<Item = Read>) -> Script {
    Script { reads: reads.into_iter().collect(), ..Script::default() }
}

fn filter(text: &str) -> Options {
    Options { filter: Some(text.into()), ..Options::default() }
}

/// Socket address of this platform.
fn sockaddr(family: u8, offset: usize, address: &[u8]) -> Option<Vec<u8>> {
    let mut bytes = vec![0; 28];
    if cfg!(target_os = "macos") {
        bytes[1] = family;
    } else {
        bytes[..2].copy_from_slice(&u16::from(family).to_ne_bytes());
    }
    bytes[offset..offset + address.len()].copy_from_slice(address);
    Some(bytes)
}

#[test]
fn interfaces_are_copied_out_of_the_lists() {
    let inet6 = if cfg!(windows) {
        23
    } else if cfg!(target_os = "macos") {
        30
    } else {
        10
    };
    let mut v6 = [0; 16];
    v6[15] = 1;
    let script = Script {
        devices: vec![
            FakeDevice {
                name: Some("eth0"),
                description: Some("Carte réseau"),
                flags: 0b110,
                addresses: vec![
                    sockaddr(17, 4, &[9; 4]),
                    sockaddr(2, 4, &[192, 0, 2, 1]),
                    None,
                    sockaddr(inet6, 8, &v6),
                ],
            },
            FakeDevice { name: None, description: None, flags: 0, addresses: vec![] },
            FakeDevice { name: Some("lo"), description: Some(""), flags: 1, addresses: vec![] },
        ],
        ..Script::default()
    };
    let journal = script.journal.clone();
    let found = interfaces_with(&fake::api(script)).unwrap();
    let expected = [
        Interface {
            name: "eth0".into(),
            description: Some("Carte réseau".into()),
            addresses: vec!["192.0.2.1".parse().unwrap(), "::1".parse().unwrap()],
            flags: InterfaceFlags { up: true, running: true, loopback: false },
        },
        Interface {
            name: "lo".into(),
            description: None,
            addresses: vec![],
            flags: InterfaceFlags { up: false, running: false, loopback: true },
        },
    ];
    assert_eq!(found, expected);
    assert_eq!(journal.count("freealldevs"), 1);
}

#[test]
fn an_empty_list_is_not_an_error_but_a_failure_is() {
    assert_eq!(interfaces_with(&fake::api(Script::default())), Ok(vec![]));
    let script = Script { list_error: Some("driver stopped"), ..Script::default() };
    let error = interfaces_with(&fake::api(script)).unwrap_err();
    assert_eq!(error.to_string(), "cannot list interfaces: driver stopped");
}

#[test]
fn packets_carry_number_time_lengths_and_link_type() {
    let script = reads([
        packet(1_700_000_000, 123_456, &[1, 2, 3], 60),
        Read::Status(0),
        packet(5, 1_500_000, &[], 0),
        packet(5, -1, &[4], 1),
    ]);
    let mut capture = open(script, &Options::default()).unwrap();

    let Event::Packet(first) = capture.next_packet().unwrap() else { panic!("packet expected") };
    assert_eq!(first.data, [1, 2, 3]);
    assert_eq!(first.metadata.number, 1);
    assert_eq!(first.metadata.timestamp, Timestamp { secs: 1_700_000_000, nanos: 123_456_000 });
    assert_eq!(first.metadata.original_len, 60);
    assert_eq!(first.metadata.link_type, LinkType::ETHERNET);

    assert!(matches!(capture.next_packet(), Ok(Event::Timeout)));

    let Event::Packet(second) = capture.next_packet().unwrap() else { panic!("packet expected") };
    assert_eq!((second.metadata.number, second.data.len()), (2, 0));
    assert_eq!(second.metadata.timestamp, Timestamp { secs: 6, nanos: 500_000_000 });

    let Event::Packet(third) = capture.next_packet().unwrap() else { panic!("packet expected") };
    assert_eq!(third.metadata.timestamp, Timestamp { secs: 4, nanos: 999_999_000 });
}

#[test]
fn nanoseconds_are_used_when_the_library_grants_them() {
    let script = Script { nanos: true, ..reads([packet(1, 123_456_789, &[0], 1)]) };
    let mut capture = open(script, &Options::default()).unwrap();
    let Event::Packet(packet) = capture.next_packet().unwrap() else { panic!("packet expected") };
    assert_eq!(packet.metadata.timestamp, Timestamp { secs: 1, nanos: 123_456_789 });
}

#[test]
fn a_library_without_the_optional_functions_works_in_microseconds() {
    let script = Script { nanos: true, ..reads([packet(1, 5, &[0], 1)]) };
    let api = fake::old_api(script);
    let mut capture = Capture::open_with(api, Wait::Library, "eth0", &Options::default()).unwrap();
    let Event::Packet(packet) = capture.next_packet().unwrap() else { panic!("packet expected") };
    assert_eq!(packet.metadata.timestamp, Timestamp { secs: 1, nanos: 5_000 });
}

#[test]
fn a_packet_never_exceeds_the_snapshot_length() {
    let options = Options { snaplen: 4, ..Options::default() };
    let mut capture = open(reads([Read::Oversized { data: vec![7; 8] }]), &options).unwrap();
    let Event::Packet(packet) = capture.next_packet().unwrap() else { panic!("packet expected") };
    assert_eq!(packet.data, [7; 4]);
}

#[test]
fn options_reach_the_library_within_bounds() {
    let script = Script::default();
    let journal = script.journal.clone();
    let options = Options {
        promiscuous: true,
        snaplen: 0,
        buffer_size: Some(u32::MAX),
        read_timeout: Duration::ZERO,
        filter: Some("tcp port 443".into()),
    };
    drop(open(script, &options).unwrap());
    let expected = [
        "create eth0",
        "set_snaplen 1",
        "set_promisc 1",
        "set_timeout 1",
        "set_buffer_size 2147483647",
        "compile tcp port 443",
        "close",
    ];
    assert_eq!(journal.calls(), expected);

    let script = Script::default();
    let journal = script.journal.clone();
    let options = Options { snaplen: u32::MAX, read_timeout: Duration::MAX, ..Options::default() };
    drop(open(script, &options).unwrap());
    let expected =
        ["create eth0", "set_snaplen 262144", "set_promisc 0", "set_timeout 1000", "close"];
    assert_eq!(journal.calls(), expected);
}

#[test]
fn activation_failures_have_distinct_errors_and_close_the_handle() {
    let (interface, detail) = (String::from("eth0"), String::from("why"));
    let cases = [
        (
            -5,
            CaptureError::UnknownInterface { interface: interface.clone(), detail: detail.clone() },
        ),
        (
            -8,
            CaptureError::PermissionDenied { interface: interface.clone(), detail: detail.clone() },
        ),
        (
            -11,
            CaptureError::PermissionDenied { interface: interface.clone(), detail: detail.clone() },
        ),
        (-9, CaptureError::InterfaceDown { interface }),
        (-1, CaptureError::Library { operation: "start the capture", detail }),
    ];
    for (activate, expected) in cases {
        let script = Script { activate, message: "why", ..Script::default() };
        let journal = script.journal.clone();
        assert_eq!(open(script, &Options::default()).unwrap_err(), expected);
        assert_eq!(journal.count("close"), 1);
    }
}

#[test]
fn a_status_without_message_is_explained() {
    let error = open(Script { activate: -8, ..Script::default() }, &Options::default());
    assert!(error.unwrap_err().to_string().contains("general meaning"));
}

#[test]
fn a_warning_does_not_prevent_the_capture() {
    let script = Script { activate: 2, message: "no promiscuous mode", ..Script::default() };
    let capture = open(script, &Options::default()).unwrap();
    assert_eq!(capture.warning(), Some("no promiscuous mode"));
    assert_eq!(open(Script::default(), &Options::default()).unwrap().warning(), None);
}

#[test]
fn a_creation_failure_reports_the_message() {
    let script = Script { create_error: Some("out of memory"), ..Script::default() };
    let error = open(script, &Options::default()).unwrap_err();
    assert_eq!(error.to_string(), "cannot open the interface: out of memory");
}

#[test]
fn bad_filters_are_reported_and_close_the_handle() {
    let script = Script::default();
    let journal = script.journal.clone();
    let error = open(script, &filter("bad")).unwrap_err();
    assert_eq!(error.to_string(), "invalid capture filter \"bad\": syntax error");
    assert_eq!(journal.count("close"), 1);

    let error = open(Script::default(), &filter("a\0b")).unwrap_err();
    assert!(matches!(error, CaptureError::BadFilter { .. }));

    let error = open(Script { setfilter: -1, ..Script::default() }, &filter("tcp")).unwrap_err();
    assert_eq!(error.to_string(), "cannot install the capture filter: general meaning");
}

#[test]
fn an_interface_name_with_a_nul_is_unknown() {
    let api = fake::api(Script::default());
    let error = Capture::open_with(api, Wait::Library, "a\0b", &Options::default()).unwrap_err();
    assert!(matches!(error, CaptureError::UnknownInterface { .. }));
}

#[test]
fn read_failures_are_errors() {
    let script =
        Script { message: "interface gone", ..reads([Read::Status(-1), Read::NoPointers]) };
    let mut capture = open(script, &Options::default()).unwrap();
    let error = capture.next_packet().unwrap_err();
    assert_eq!(error.to_string(), "cannot read from the interface: interface gone");
    let error = capture.next_packet().unwrap_err();
    assert!(error.to_string().contains("returned no packet"));
}

#[test]
fn a_break_from_the_library_stops_for_good() {
    let mut capture =
        open(reads([Read::Status(-2), packet(0, 0, &[1], 1)]), &Options::default()).unwrap();
    assert!(matches!(capture.next_packet(), Ok(Event::Stopped)));
    assert!(matches!(capture.next_packet(), Ok(Event::Stopped)));
}

#[test]
fn stats_are_read_or_fail() {
    let mut capture = open(Script::default(), &Options::default()).unwrap();
    let expected = Stats { received: 10, dropped: 3, interface_dropped: 1 };
    assert_eq!(capture.stats(), Ok(expected));
    let mut capture = open(Script { stats: -1, ..Script::default() }, &Options::default()).unwrap();
    assert!(capture.stats().is_err());
}

#[test]
fn link_types_use_the_values_of_capture_files() {
    for (datalink, expected) in [(0, 0), (12, 101), (11, 100), (113, 113), (127, 127)] {
        let capture = open(Script { datalink, ..Script::default() }, &Options::default()).unwrap();
        assert_eq!(capture.link_type(), LinkType(expected));
    }
    for datalink in [-3, 70_000] {
        assert!(open(Script { datalink, ..Script::default() }, &Options::default()).is_err());
    }
}

#[test]
fn polling_waits_for_a_late_packet_then_times_out() {
    let script = reads([Read::Status(0), Read::Status(0), packet(0, 0, &[1], 1)]);
    let journal = script.journal.clone();
    let options = Options { read_timeout: Duration::from_millis(500), ..Options::default() };
    let mut capture = Capture::open_with(fake::api(script), Wait::Poll, "eth0", &options).unwrap();
    assert_eq!(journal.count("setnonblock 1"), 1);
    assert!(matches!(capture.next_packet(), Ok(Event::Packet(_))));
    let start = Instant::now();
    assert!(matches!(capture.next_packet(), Ok(Event::Timeout)));
    assert!(start.elapsed() >= Duration::from_millis(500));
}

#[test]
fn a_capture_moves_to_a_thread_and_is_stopped_from_another() {
    for wait in [Wait::Library, Wait::Poll] {
        let script = Script::default();
        let journal = script.journal.clone();
        let mut capture =
            Capture::open_with(fake::api(script), wait, "eth0", &Options::default()).unwrap();
        let stop = capture.stop_handle();
        let reader = thread::spawn(move || {
            loop {
                match capture.next_packet().unwrap() {
                    Event::Stopped => return,
                    Event::Packet(_) => panic!("no packet was scripted"),
                    Event::Timeout => thread::yield_now(),
                }
            }
        });
        assert!(!stop.is_stopped());
        stop.stop();
        reader.join().unwrap();
        assert_eq!(journal.count("close"), 1);
        // The handle outlives the capture.
        stop.stop();
        assert!(stop.is_stopped());
    }
}
