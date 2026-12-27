//! FTP, SMTP, POP3, IMAP and SSH.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, reason = "test code")]

use octetry_core::{
    Detail, DiagnosticKind, Dissection, DissectionView, Dissector, Engine, FieldValue,
    OpaqueReason, RegistryBuilder, ResourceLimits, Route,
};
use octetry_protocols::{commands, default_registry, register_all, ssh};
use octetry_testkit::{
    Ipv4Builder, check, ethernet, packet, server_frames, ssh_negotiation, ssh_packet, tcp,
};
use proptest::{collection::vec, prelude::*, sample::Index};

fn with<R>(port: u16, content: &[u8], test: impl FnOnce(DissectionView<'_>) -> R) -> R {
    let segment = tcp(port, 50000, 0x18, &[], content);
    let data = ethernet(0x0800, &Ipv4Builder::new(6, [1; 4], [2; 4]).build(&segment));
    let engine = Engine::new(default_registry().unwrap(), ResourceLimits::default());
    let mut out = Dissection::default();
    let packet = packet(&data, u32::try_from(data.len()).unwrap(), 1);
    test(engine.dissect(packet, Detail::Fields, &mut out))
}

fn kinds(view: DissectionView<'_>) -> Vec<DiagnosticKind> {
    view.dissection().diagnostics().iter().map(|d| d.kind).collect()
}

fn innermost(view: DissectionView<'_>) -> &'static str {
    view.layers().next_back().unwrap().protocol().spec().root.name
}

fn info(view: DissectionView<'_>) -> String {
    let mut text = String::new();
    view.layers().next_back().unwrap().write_info(&mut text).unwrap();
    text
}

/// Fields of the last layer without the prefix of the protocol, as `name=value`.
fn fields(view: DissectionView<'_>) -> Vec<String> {
    let root = view.layers().next_back().unwrap().root().unwrap();
    let value = |value| match value {
        FieldValue::None => String::new(),
        FieldValue::Unsigned(v) => format!("={v}"),
        FieldValue::Bool(v) => format!("={v}"),
        FieldValue::Bytes(v) => format!("=({})", v.len()),
        FieldValue::Str(v) => format!("={v}"),
        other => panic!("unexpected {other:?}"),
    };
    let name = |name: &'static str| name.split_once('.').unwrap().1;
    root.descendants().map(|f| format!("{}{}", name(f.spec().name), value(f.value()))).collect()
}

#[test]
fn numbered_replies() {
    with(21, b"230-Hi\r\n 230 free\r\n220 text\r\n230 Done\r\n200\r\n", |view| {
        assert_eq!(
            fields(view),
            [
                "line=230-Hi",
                "response.status=230",
                "response.text=Hi",
                // Inside a long reply, only the same code counts.
                "line= 230 free",
                "line=220 text",
                "line=230 Done",
                "response.status=230",
                "response.text=Done",
                "line=200",
                "response.status=200",
            ]
        );
        assert_eq!((info(view).as_str(), kinds(view)), ("230-Hi", vec![]));
    });
    // A mail that a server receives, or a number that is not a code.
    for other in [&b"Hello\r\n"[..], b"2500 a\r\n", b"900 a\r\n", b"MAILS x\r\n", b"\r\n"] {
        with(25, other, |view| assert_eq!(innermost(view), "tcp"));
    }
}

#[test]
fn commands_in_a_row() {
    with(587, b"mail FROM:<a@b.c>\r\nDATA\r\nHello\r\n", |view| {
        assert_eq!(
            fields(view),
            [
                "line=mail FROM:<a@b.c>",
                "request.command=mail",
                "request.arg=FROM:<a@b.c>",
                "line=DATA",
                "request.command=DATA",
            ]
        );
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 7);
        assert_eq!(kinds(view), []);
    });
    // The end of the line may be in the next segment.
    with(21, b"RETR repo", |view| {
        assert_eq!((innermost(view), info(view).as_str()), ("ftp", "RETR repo"));
        assert_eq!(kinds(view).len(), 1);
    });
}

#[test]
fn signed_replies() {
    with(110, b"-ERR no\r\n", |view| {
        assert_eq!(fields(view), ["line=-ERR no", "response.status=-ERR", "response.text=no"]);
    });
    // The mail itself is not decoded.
    with(110, b"+OK\r\nSubject: x\r\n", |view| {
        assert_eq!(fields(view), ["line=+OK", "response.status=+OK"]);
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 12);
    });
}

#[test]
fn tagged_lines() {
    with(143, b"a1 login bob pw\r\n* 3 EXISTS\r\n* BYE x\r\na1 NO\r\n+ go\r\n", |view| {
        assert_eq!(
            fields(view),
            [
                "line=a1 login bob pw",
                "tag=a1",
                "request.command=login",
                "request.arg=bob pw",
                "line=* 3 EXISTS",
                "tag=*",
                "response.text=3 EXISTS",
                "line=* BYE x",
                "tag=*",
                "response.status=BYE",
                "response.text=x",
                "line=a1 NO",
                "tag=a1",
                "response.status=NO",
                "line=+ go",
                "response.status=+",
                "response.text=go",
            ]
        );
    });
    // What follows a size is raw, even if it looks like a command.
    with(143, b"* 1 FETCH {9}\r\na1 NOOP\r\n", |view| {
        assert_eq!(fields(view).len(), 3);
        assert_eq!(view.dissection().undissected().unwrap().range.len(), 9);
    });
}

#[test]
fn ssh_start() {
    let content = [&b"SSH-2.0-Test\r\n"[..], &ssh_packet(20, &ssh_negotiation())].concat();
    with(22, &content, |view| {
        let fields = fields(view);
        assert_eq!(fields[..2], ["protocol=SSH-2.0-Test", "packet"]);
        assert_eq!(
            fields[4..16],
            [
                "message_code=20",
                "cookie=(16)",
                "kex_algorithms=curve25519-sha256",
                "server_host_key_algorithms=ssh-ed25519",
                "encryption_algorithms_client_to_server=aes256-ctr",
                "encryption_algorithms_server_to_client=aes128-ctr",
                "mac_algorithms_client_to_server=hmac-sha2-256",
                "mac_algorithms_server_to_client=hmac-sha1",
                "compression_algorithms_client_to_server=none",
                "compression_algorithms_server_to_client=zlib",
                "languages_client_to_server=",
                "languages_server_to_client=",
            ]
        );
        assert_eq!(fields[16], "first_kex_packet_follows=false");
        assert_eq!(info(view), "SSH-2.0-Test, Key exchange init");
        assert_eq!((kinds(view), view.dissection().undissected()), (vec![], None));
    });
}

#[test]
fn ssh_encryption_starts() {
    let secret = [0xA5; 48];
    let content = [&ssh_packet(31, &[1; 9])[..], &ssh_packet(21, &[]), &secret].concat();
    with(22, &content, |view| {
        assert_eq!(info(view), "Key exchange, New keys");
        let rest = view.dissection().undissected().unwrap();
        assert_eq!((rest.reason, rest.range.len()), (OpaqueReason::Encrypted, 48));
        assert_eq!(kinds(view), []);
    });
    // Later segments cannot be told from anything else.
    with(22, &secret, |view| assert_eq!(innermost(view), "tcp"));
    // A list longer than its packet.
    let mut negotiation = ssh_negotiation();
    negotiation[16] = 0xFF;
    with(22, &ssh_packet(20, &negotiation), |view| {
        assert!(matches!(kinds(view)[..], [DiagnosticKind::UnexpectedEnd { .. }]));
    });
}

/// Full registry, plus each dissector reachable directly through a link type.
fn engine(limits: ResourceLimits) -> Engine {
    static DIRECT: [&(dyn Dissector + Sync); 5] = [
        &commands::ftp::DISSECTOR,
        &commands::smtp::DISSECTOR,
        &commands::pop::DISSECTOR,
        &commands::imap::DISSECTOR,
        &ssh::Ssh,
    ];
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder).unwrap();
    for (dissector, link) in DIRECT.into_iter().zip(1000..) {
        builder.register(dissector, &[Route::LinkType(link)]).unwrap();
    }
    Engine::new(builder.build(), limits)
}

fn limits() -> impl Strategy<Value = ResourceLimits> {
    let tight = (0..6u8, 0..5u8, 0..60u16, 0..3u16).prop_map(
        |(max_layers, max_depth, max_fields, max_diagnostics)| ResourceLimits {
            max_layers,
            max_depth,
            max_fields,
            max_diagnostics,
        },
    );
    prop_oneof![3 => Just(ResourceLimits::default()), 1 => tight]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 4000, ..ProptestConfig::default() })]

    #[test]
    fn random_bytes(
        link in 1000..1005u16,
        first in prop::sample::select(vec![
            &b"250-"[..], b"USER ", b"+OK ", b"* ", b"a1 OK ", b"SSH-", b"\0\0\0\x0C\x04\x14",
        ]),
        data in vec(any::<u8>(), 0..200),
        original_len in prop_oneof![0..300u32, any::<u32>()],
        limits in limits(),
    ) {
        check(&engine(limits), limits, packet(&data, original_len, link));
        let data = [first, &data[..]].concat();
        check(&engine(limits), limits, packet(&data, original_len, link));
    }

    #[test]
    fn damaged_frames(
        frame in any::<Index>(),
        patches in vec((any::<Index>(), any::<u8>()), 0..5),
        cut in prop::option::of(any::<Index>()),
        limits in limits(),
    ) {
        let frames = server_frames();
        let mut data = frames[frame.index(frames.len())].clone();
        let original_len = u32::try_from(data.len()).unwrap();
        for (index, value) in patches {
            let index = index.index(data.len());
            data[index] = value;
        }
        if let Some(cut) = cut {
            data.truncate(cut.index(data.len()));
        }
        check(&engine(limits), limits, packet(&data, original_len, 1));
    }
}
