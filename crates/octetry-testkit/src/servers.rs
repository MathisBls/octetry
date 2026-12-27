//! Conversations with servers: files, mail and remote control.

use crate::{Ipv4Builder, ethernet, tcp};

/// Unencrypted SSH packet, padded to a multiple of eight bytes.
pub fn ssh_packet(code: u8, content: &[u8]) -> Vec<u8> {
    let mut padding = 4;
    while !(6 + content.len() + padding).is_multiple_of(8) {
        padding += 1;
    }
    let len = u32::try_from(2 + content.len() + padding).expect("packet too long");
    let padding_len = u8::try_from(padding).expect("padding below 12");
    [&len.to_be_bytes()[..], &[padding_len, code], content, &vec![0; padding]].concat()
}

/// Content of the SSH negotiation.
pub fn ssh_negotiation() -> Vec<u8> {
    let lists = ["curve25519-sha256", "ssh-ed25519", "aes256-ctr", "aes128-ctr", "hmac-sha2-256"];
    let mut content = vec![7; 16];
    for list in lists.into_iter().chain(["hmac-sha1", "none", "zlib", "", ""]) {
        content.extend(u32::try_from(list.len()).expect("short list").to_be_bytes());
        content.extend(list.as_bytes());
    }
    content.extend([0; 5]);
    content
}

/// One frame per kind of message: port of the server, then content.
pub fn server_frames() -> Vec<Vec<u8>> {
    let negotiation = ssh_packet(20, &ssh_negotiation());
    let messages: [(u16, &[u8]); 18] = [
        (21, b"220-Welcome\r\n free text\r\n220 Ready\r\n"),
        (21, b"USER bob\r\n"),
        (21, b"PASS hunter2\r\n"),
        (21, b"RETR report.pdf\r\n"),
        (21, b"550 No such file\r\n"),
        (25, b"250-mail.example.com\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"),
        (25, b"MAIL FROM:<a@example.com>\r\nRCPT TO:<b@example.com>\r\nDATA\r\n"),
        (587, b"AUTH PLAIN AGJvYgBodW50ZXIy\r\n"),
        (110, b"+OK 2 messages\r\n"),
        (110, b"RETR 1\r\n"),
        (110, b"-ERR no such message\r\n"),
        (143, b"a1 LOGIN bob hunter2\r\n"),
        (143, b"* 3 EXISTS\r\n* OK [UIDNEXT 4] next\r\na2 OK done\r\n"),
        (143, b"a3 FETCH 1 BODY[]\r\n"),
        (143, b"* 1 FETCH (BODY[] {5}\r\nhello)\r\n"),
        (22, b"SSH-2.0-OpenSSH_9.9\r\n"),
        (22, &negotiation),
        (22, &[&ssh_packet(31, &[1; 40])[..], &ssh_packet(21, &[]), &[0xA5; 48]].concat()),
    ];
    let frame = |(port, content): (u16, &[u8])| {
        let segment = tcp(port, 50000, 0x18, &[], content);
        ethernet(0x0800, &Ipv4Builder::new(6, [192, 0, 2, 1], [192, 168, 1, 10]).build(&segment))
    };
    messages.into_iter().map(frame).collect()
}
