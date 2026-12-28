#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic, reason = "test code")]

use super::*;
use crate::{
    dto::{Lock, Query, Saved},
    source::Tail,
};
use octetry_analysis::KeyLog;
use octetry_capfile::{CaptureReader, PcapngWriter};
use octetry_explain::Lang;
use std::{fs::File, io::BufWriter, time::Instant};

struct Silent;
impl Listener for Silent {
    fn status(&self, _: Status) {}
    fn filter(&self, _: FilterStatus) {}
}

fn fixture(name: &str) -> PathBuf {
    [env!("CARGO_MANIFEST_DIR"), "../../../fixtures", name].iter().collect()
}

fn wait(what: &str, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(20), "timeout: {what}");
        thread::sleep(Duration::from_millis(2));
    }
}

fn open(name: &str) -> Arc<Session> {
    let session = Session::open(1, &fixture(name), Arc::new(Silent)).unwrap();
    wait("loading", || session.data().finished);
    session
}

fn matches(session: &Arc<Session>, query: Query) -> Result<usize, String> {
    session.set_filter(query).unwrap();
    let total = session.data().index.len();
    let state = || {
        let filter = lock(&session.filter);
        filter.as_ref().map(|f| (f.matches.len(), f.scanned, f.error.clone()))
    };
    wait("filter", || {
        state().is_none_or(|(_, scanned, error)| scanned == total || error.is_some())
    });
    match state() {
        Some((_, _, Some(error))) => Err(error),
        Some((count, ..)) => Ok(count),
        None => Ok(total),
    }
}

fn text(text: &str) -> Query {
    Query { text: text.to_owned(), problems: false, protocol: None, conversation: None, way: None }
}

fn temporary(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("octetry-test-{}-{name}", std::process::id()))
}

#[test]
fn the_sample_tells_its_story() {
    let session = open("demo.pcap");
    let status = session.status();
    assert_eq!(status.state, State::Ready);
    assert_eq!((status.packets, status.problems, status.truncated), (70, 2, 0));
    assert!(!status.unsaved);

    let rows = session.rows(0, 500, Lang::En).unwrap();
    assert_eq!(rows.len(), 70);
    assert_eq!((rows[12].number, rows[12].protocol, rows[12].info.as_str()), (13, "HTTP", "GET /"));
    assert_eq!(rows[12].source, "192.168.1.10:53200");
    assert!(rows.iter().all(|row| !row.headline.is_empty()));
    assert!(rows[60].problem.is_some() && rows[61].problem.is_some());
    assert!(session.rows(70, 10, Lang::En).unwrap().is_empty());
    assert!(session.rows(usize::MAX, usize::MAX, Lang::En).unwrap().is_empty());

    let timeline = session.timeline(20);
    assert_eq!(timeline.counts.iter().sum::<u32>(), 70);
    assert_eq!(timeline.problems.iter().sum::<u32>(), 2);
    assert_eq!((session.packet_at(0.0), session.packet_at(1.0)), (1, 70));
}

#[test]
fn a_packet_is_explained_in_both_languages() {
    let session = open("demo.pcap");
    let (en, fr) = (session.packet(8, Lang::En).unwrap(), session.packet(8, Lang::Fr).unwrap());
    assert!(en.summary.contains("www.example.com") && fr.summary.contains("www.example.com"));
    assert_ne!(en.summary, fr.summary);
    assert_eq!(en.layers.len(), 4);
    assert_eq!(en.hex.len(), en.captured * 2);
    for layer in &en.layers {
        assert!(layer.help.is_some() && !layer.fields.is_empty(), "{}", layer.name);
    }
    assert!(session.packet(0, Lang::En).is_err() && session.packet(71, Lang::En).is_err());
}

#[test]
fn filters_narrow_the_list() {
    let session = open("demo.pcap");
    assert_eq!(matches(&session, text("dns")), Ok(6));
    assert_eq!(session.rows(0, 1, Lang::En).unwrap()[0].number, 8);
    // Packet 10 is not shown: the next one that is, 27, comes third.
    assert_eq!(session.locate(10), 2);
    assert_eq!(matches(&session, Query { problems: true, ..text("") }), Ok(2));
    assert_eq!(matches(&session, Query { protocol: Some("ARP".into()), ..text("") }), Ok(2));
    assert_eq!(matches(&session, Query { protocol: Some("none".into()), ..text("") }), Ok(0));
    assert_eq!(matches(&session, Query { problems: true, ..text("dns") }), Ok(0));
    assert!(matches(&session, text("tcp.prot == 1")).unwrap_err().contains("tcp.port"));
    assert_eq!(matches(&session, text("")), Ok(70));
}

#[test]
fn conversations_and_their_content() {
    let session = open("demo.pcap");
    let all = session.conversations();
    let web = all.items.iter().find(|c| c.server == "203.0.113.80:80").unwrap();
    assert_eq!((web.state, web.client.as_str()), (Some("closed"), "192.168.1.10:53200"));
    let refused = all.items.iter().find(|c| c.server.ends_with(":9100")).unwrap();
    assert_eq!(refused.state, Some("reset"));

    let stream = session.stream(web.id, None).unwrap();
    assert!(stream.chunks[0].from_client);
    assert!(stream.chunks[0].text.as_ref().unwrap().starts_with("GET / HTTP/1.1\n"));
    let received: usize = stream.chunks.iter().filter(|c| !c.from_client).map(|c| c.size).sum();
    // The repeated segment counts once.
    assert_eq!(received, 1460 * 3 + 910);
    assert!(stream.chunks.iter().all(|c| c.gap == 0));

    let tls = all.items.iter().find(|c| c.server == "198.51.100.43:443").unwrap();
    let stream = session.stream(tls.id, None).unwrap();
    assert_eq!(stream.server_name.as_deref(), Some("docs.example.org"));
    assert!(stream.chunks[0].text.is_none());
    assert!(session.stream(9999, None).is_err());

    let only = Query { conversation: Some(web.id), ..text("") };
    assert_eq!(matches(&session, only), Ok(17));
}

#[test]
fn an_encrypted_exchange_is_read_with_its_keys() {
    let session = open("https.pcap");
    let locked = session.stream(0, None).unwrap();
    assert_eq!(locked.lock, Some(Lock::NoFile));
    assert!(!locked.chunks.is_empty() && locked.chunks.iter().all(|c| c.text.is_none()));
    let none = KeyLog::parse(b"");
    assert_eq!(session.stream(0, Some(&none)).unwrap().lock, Some(Lock::NoKeys));

    let keys = key_log(&fixture("https-keys.txt")).unwrap();
    let open = session.stream(0, Some(&keys)).unwrap();
    assert_eq!((open.lock, open.incomplete), (Some(Lock::Open), false));
    assert_eq!(open.server_name.as_deref(), Some("example.test"));
    let titles: Vec<_> = open.chunks.iter().map(|c| &c.http.as_ref().unwrap().title[..]).collect();
    assert_eq!(
        titles,
        ["GET https://example.test/first", "GET https://example.test/second", "200 OK", "200 OK"]
    );
    assert_eq!(open.chunks[2].text.as_deref(), Some("part 0 of 1\npart 1 of 1\n"));
    assert!(key_log(&fixture("absent")).is_err());
}

#[test]
fn fragments_belong_to_their_conversation() {
    let session = open("fragments.pcap");
    let conversations = session.conversations();
    assert_eq!(conversations.total, 1);
    let id = conversations.items[0].id;
    let total = session.data().index.len();
    assert_eq!(matches(&session, Query { conversation: Some(id), ..text("") }), Ok(total));
    let size: usize = session.stream(id, None).unwrap().chunks.iter().map(|c| c.size).sum();
    assert_eq!(size, 1000);
    // Every fragment counts, with its own headers.
    let (counted, sizes) = (&conversations.items[0], session.status().bytes);
    assert_eq!((counted.sent_packets, counted.sent_bytes), (total as u64, sizes));
}

#[test]
fn saved_packets_are_the_same() {
    let session = open("demo.pcap");
    matches(&session, text("dns")).unwrap();
    let target = temporary("dns.pcapng");
    assert_eq!(session.save(&target, true).unwrap().packets, 6);
    // Saving again over one's own earlier export is allowed.
    assert_eq!(session.save(&target, false).unwrap(), Saved { packets: 70, clamped: 0 });
    let copy = Session::open(2, &target, Arc::new(Silent)).unwrap();
    wait("loading", || copy.data().finished);
    for number in 1..=70 {
        let (a, b) = (session.packet(number, Lang::En), copy.packet(number, Lang::En));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!((a.hex, a.epoch.to_bits()), (b.hex, b.epoch.to_bits()));
    }
    assert!(copy.save(&target, false).is_err(), "the open file must be protected");
    fs::remove_file(target).unwrap();
}

#[test]
fn unusable_files_are_refused_and_damaged_ones_shown() {
    let silent = || Arc::new(Silent);
    assert_eq!(Session::open(1, &fixture("absent"), silent()).err().unwrap().code, "open");
    assert_eq!(Session::open(1, &fixture("README.md"), silent()).err().unwrap().code, "format");
    let cut = open("cut_file.pcap").status();
    assert_eq!(cut.state, State::Damaged);
    assert!(cut.packets > 0 && cut.error.is_some());
}

/// What a live capture does after the driver: a file that grows while it is read.
#[test]
fn a_growing_file_is_followed_to_its_end() {
    let path = temporary("live.pcapng");
    let done = Arc::new(AtomicBool::new(false));
    let mut writer = PcapngWriter::new(BufWriter::new(File::create(&path).unwrap())).unwrap();
    writer.flush().unwrap();
    let tail = Tail::new(&path, done.clone()).unwrap();
    let mut session = Session::new(1, path.clone(), None, Arc::new(Silent)).unwrap();
    session.batch = 1;
    let session = Arc::new(session);
    session.run(move || CaptureReader::new(tail)).unwrap();
    session.set_filter(text("dns")).unwrap();

    let mut reader = CaptureReader::new(File::open(fixture("demo.pcap")).unwrap()).unwrap();
    let mut written = 0;
    while let Some(packet) = reader.next_packet().unwrap() {
        writer.write_packet(packet).unwrap();
        written += 1;
        if written == 30 {
            writer.flush().unwrap();
            wait("half of the packets", || session.status().packets >= 1);
            assert!(!session.data().finished);
        }
    }
    writer.flush().unwrap();
    done.store(true, Ordering::Release);
    wait("the end", || session.data().finished);
    assert_eq!(session.status().packets, 70);
    wait("the filter", || lock(&session.filter).as_ref().unwrap().scanned == 70);
    assert_eq!(lock(&session.filter).as_ref().unwrap().matches.len(), 6);
    fs::remove_file(path).unwrap();
}

#[test]
fn an_incomplete_export_is_refused() {
    let session = open("demo.pcap");
    let target = temporary("refused.pcapng");
    let refused = |filtered| session.save(&target, filtered).unwrap_err().message;
    assert!(matches(&session, text("tcp.prot == 1")).is_err());
    assert!(refused(true).contains("not valid"));
    matches(&session, text("dns")).unwrap();
    lock(&session.filter).as_mut().unwrap().scanned = 69;
    assert!(refused(true).contains("still running"));
    session.data_mut().finished = false;
    assert!(refused(false).contains("still being read"));
    session.data_mut().finished = true;
    // Somebody else's file is left alone.
    let partial = temporary(&format!("refused.pcapng.{}.part", std::process::id()));
    fs::write(&partial, b"mine").unwrap();
    assert!(session.save(&target, false).is_err());
    assert_eq!(fs::read(&partial).unwrap(), b"mine");
    fs::remove_file(partial).unwrap();
    assert!(!target.exists());
}

#[test]
fn filters_are_numbered_in_order() {
    let session = open("demo.pcap");
    let first = session.set_filter(text("dns")).unwrap();
    let cleared = session.set_filter(text("")).unwrap();
    assert!(cleared > first && lock(&session.filter).is_none());
    assert!(Session::open(1, &std::env::temp_dir(), Arc::new(Silent)).is_err());
}

/// Captures the loopback interface for real, and finds this very test behind the connection.
#[test]
#[ignore = "needs a capture library and the right to capture"]
fn a_live_capture_names_the_program() {
    use std::{
        io::Write,
        net::{TcpListener, TcpStream},
    };
    let interfaces = octetry_capture::interfaces().unwrap();
    let loopback = interfaces.into_iter().find(|i| i.flags.loopback).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let filter = format!("tcp port {}", address.port());
    let local = vec![address.ip()];
    let session =
        Session::capture(1, &loopback.name, "loopback", local, &filter, Arc::new(Silent)).unwrap();
    let client = TcpStream::connect(address).unwrap();
    let program = || session.conversations().items.first().and_then(|row| row.program.clone());
    wait("the program", || {
        (&client).write_all(b"hello").unwrap();
        program().is_some()
    });
    let expected = std::env::current_exe().unwrap();
    assert!(expected.to_string_lossy().contains(&program().unwrap()));
    assert_eq!(session.packet(1, Lang::En).unwrap().program, program());
    session.discard();
}
