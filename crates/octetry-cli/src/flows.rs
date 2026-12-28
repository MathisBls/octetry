use crate::{
    FileArgs,
    error::Error,
    input::{self, Source},
    render::{MUTED, Output, TITLE, WARNING, escaped},
    show::hexadecimal,
};
use octetry_analysis::{
    Content, Exchange, Flows, Input, KeyLog, MAX_KEY_LOG, Obstacle, Part, exchange, title,
};
use octetry_core::Address;
use octetry_reassembly::{
    Conversation, ConversationId, ConversationTable, Direction, Endpoint, Observation, Recorded,
    StreamRecorder, TcpClose, TcpReassembler, Transport,
};
use std::{
    fs::File,
    io,
    io::{Read, Write},
    ops::ControlFlow,
    path::Path,
};

/// Data kept to print a conversation.
const STREAM_LIMIT: usize = 16 << 20;

fn endpoint(Endpoint { address, port }: Endpoint) -> String {
    match address {
        Address::Ipv6(ip) => format!("[{ip}]:{port}"),
        other => format!("{other}:{port}"),
    }
}

fn transport(transport: Transport) -> &'static str {
    match transport {
        Transport::TCP => "TCP",
        Transport::UDP => "UDP",
        _ => "other",
    }
}

fn state(conversation: &Conversation) -> &'static str {
    conversation.tcp.map_or("", |tcp| match tcp.close() {
        TcpClose::Reset(_) => "reset",
        TcpClose::Fin => "closed",
        TcpClose::HalfClosed(_) => "closing",
        TcpClose::Open if tcp.handshake_seen() => "open",
        TcpClose::Open => "partial",
    })
}

pub(crate) fn conversations(file: &FileArgs) -> Result<(), Error> {
    let engine = input::engine()?;
    let mut source = Source::open(file)?;
    let (mut flows, mut table) = (Flows::new()?, ConversationTable::default());
    let end = source.each(&engine, |packet, view| {
        flows.push(packet, view, |unit, _| {
            if let Input::Tcp(info, _) | Input::Datagram(info, _) | Input::Other(info) = unit {
                table.observe(&info);
            }
        });
        Ok(ControlFlow::Continue(()))
    })?;

    let mut out = Output::stdout();
    let title = out.style(TITLE);
    writeln!(
        out.writer,
        "{title}{:>5}  {:<4}  {:<22}  {:<22}  {:>8}  {:>10}  {:>8}  {:>10}  State{title:#}",
        "Id", "", "Client", "Server", "Sent", "Bytes", "Received", "Bytes"
    )?;
    for conversation in table.conversations() {
        let client = conversation.initiator;
        let (sent, received) =
            (conversation.traffic(client), conversation.traffic(client.reverse()));
        writeln!(
            out.writer,
            "{:>5}  {:<4}  {:<22}  {:<22}  {:>8}  {:>10}  {:>8}  {:>10}  {}",
            conversation.id.0,
            transport(conversation.transport),
            endpoint(conversation.sender(client)),
            endpoint(conversation.sender(client.reverse())),
            sent.packets,
            sent.bytes,
            received.packets,
            received.bytes,
            state(conversation),
        )?;
    }
    let guessed = table
        .conversations()
        .iter()
        .filter(|c| c.transport == Transport::TCP && !c.initiator_known)
        .count();
    if guessed > 0 {
        let muted = out.style(MUTED);
        writeln!(
            out.writer,
            "{muted}{guessed} TCP conversations began before the capture: which side is the client is a guess{muted:#}"
        )?;
    }
    let count = table.untracked().packets;
    if count > 0 {
        let warning = out.style(WARNING);
        writeln!(
            out.writer,
            "{warning}{count} packets are in conversations not listed{warning:#}"
        )?;
    }
    out.flush()?;
    end
}

/// Something said in the conversation.
struct Message {
    from_client: bool,
    packet: u64,
    /// Bytes missing before this message.
    gap: u64,
    /// First line and headers of an HTTP/2 message.
    head: Vec<String>,
    data: Vec<u8>,
}

/// Reads the keys at the start, so that a wrong path is reported at once.
fn key_log(path: &Path) -> Result<KeyLog, Error> {
    let open = |source| Error::Open { path: path.to_owned(), source };
    let mut text = Vec::new();
    File::open(path).map_err(open)?.take(MAX_KEY_LOG).read_to_end(&mut text).map_err(open)?;
    let keys = KeyLog::parse(&text);
    if keys.is_empty() { Err(Error::NoKeys(path.to_owned())) } else { Ok(keys) }
}

/// What to tell when the data stays encrypted.
fn locked(obstacle: Option<Obstacle>) -> String {
    match obstacle {
        None => "encrypted with TLS: `--keys` can decrypt it, see docs/decryption.md".into(),
        Some(Obstacle::NoHandshake) => {
            "not decrypted: the beginning of the connection was not captured".into()
        }
        Some(Obstacle::NoKeys) => "not decrypted: the file has no key for this connection".into(),
        Some(Obstacle::WrongKeys) => "not decrypted: the keys do not fit this connection".into(),
        Some(Obstacle::Version(version)) => {
            format!("not decrypted: TLS version 0x{version:04x} is not supported")
        }
        Some(Obstacle::Cipher(cipher)) => {
            format!("not decrypted: cipher suite 0x{cipher:04x} is not supported")
        }
        Some(_) => "not decrypted".into(),
    }
}

fn message(part: Part) -> Message {
    let Part { from_client, packet, content } = part;
    let (head, data) = match content {
        Content::Bytes(data) => (Vec::new(), data),
        Content::Http2 { message, .. } => {
            let text = |bytes: &[u8]| escaped(&String::from_utf8_lossy(bytes));
            let mut head = vec![escaped(&title(&message))];
            let headers = message.headers.iter().filter(|h| !h.name.starts_with(b":"));
            head.extend(headers.map(|h| format!("{}: {}", text(&h.name), text(&h.value))));
            (head, message.body)
        }
    };
    Message { from_client, packet, gap: 0, head, data }
}

pub(crate) fn stream(file: &FileArgs, id: u32, keys: Option<&Path>) -> Result<(), Error> {
    let keys = keys.map(key_log).transpose()?;
    let id = ConversationId(id);
    let engine = input::engine()?;
    let mut source = Source::open(file)?;
    let (mut flows, mut table) = (Flows::new()?, ConversationTable::default());
    let mut reassembler = TcpReassembler::default();
    let mut recorder = StreamRecorder::new(STREAM_LIMIT);
    let mut datagrams = Vec::new();
    let mut size = 0;
    let end = source.each(&engine, |packet, view| {
        flows.push(packet, view, |unit, _| {
            let (Input::Tcp(info, _) | Input::Datagram(info, _) | Input::Other(info)) = unit else {
                return;
            };
            let Observation::Tracked { id: found, direction, .. } = table.observe(&info) else {
                return;
            };
            if found != id {
                return;
            }
            match unit {
                Input::Tcp(_, segment) => {
                    reassembler.push(id, direction, &segment, &mut |event| recorder.record(&event));
                }
                Input::Datagram(info, data) if !data.is_empty() && size < STREAM_LIMIT => {
                    size += data.len();
                    datagrams.push((direction, info.number, data.to_vec()));
                }
                _ => {}
            }
        });
        Ok(ControlFlow::Continue(()))
    })?;
    reassembler.finish(&mut |event| recorder.record(&event));
    let Some(conversation) = table.get(id) else {
        return Err(Error::Absent { what: "conversation", id: id.0.into() });
    };

    let client = conversation.initiator;
    let mut messages: Vec<_> = datagrams
        .into_iter()
        .map(|(direction, packet, data)| Message {
            from_client: direction == client,
            packet,
            gap: 0,
            head: Vec::new(),
            data,
        })
        .collect();
    let mut notes = Vec::new();
    match exchange(&recorder, client, keys.as_ref()) {
        Exchange::Open { decrypted, parts, incomplete } => {
            messages.extend(parts.into_iter().map(message));
            if decrypted {
                notes.push("decrypted with the keys you gave".to_owned());
            }
            if incomplete {
                notes.push("some data could not be read".to_owned());
            }
        }
        other => {
            if let Exchange::Locked(obstacle) = other {
                notes.push(locked(obstacle));
            }
            messages.extend(recorded(&recorder, client));
        }
    }
    let mut out = Output::stdout();
    let server = conversation.sender(client.reverse());
    print(&mut out, &messages, &endpoint(conversation.sender(client)), &endpoint(server))?;
    if conversation.tcp.is_some_and(|tcp| tcp.conflicting_syn() > 0) {
        let warning = out.style(WARNING);
        writeln!(
            out.writer,
            "{warning}another connection used the same ports: its data may be missing here{warning:#}"
        )?;
    }
    for note in notes {
        let warning = out.style(WARNING);
        writeln!(out.writer, "{warning}{note}{warning:#}")?;
    }
    if recorder.is_truncated() || size >= STREAM_LIMIT {
        let warning = out.style(WARNING);
        writeln!(out.writer, "{warning}only the first {STREAM_LIMIT} bytes are shown{warning:#}")?;
    }
    out.flush()?;
    end
}

/// Bytes as they were sent, one message per change of speaker.
fn recorded(recorder: &StreamRecorder, client: Direction) -> Vec<Message> {
    let mut messages: Vec<Message> = Vec::new();
    // Bytes missing from the client, then from the server, not reported yet.
    let mut gaps = (0, 0);
    for item in recorder.dialogue() {
        let (Recorded::Data { direction, .. } | Recorded::Gap { direction, .. }) = item;
        let from_client = *direction == client;
        let gap = if from_client { &mut gaps.0 } else { &mut gaps.1 };
        match item {
            Recorded::Gap { len, .. } => *gap += len,
            Recorded::Data { data, packet, .. } => {
                let gap = std::mem::take(gap);
                match messages.last_mut() {
                    // One message can take several segments.
                    Some(last) if last.from_client == from_client && gap == 0 => {
                        last.data.extend(data);
                    }
                    _ => messages.push(Message {
                        from_client,
                        packet: *packet,
                        gap,
                        head: Vec::new(),
                        data: data.clone(),
                    }),
                }
            }
        }
    }
    messages
}

fn print(out: &mut Output, messages: &[Message], client: &str, server: &str) -> io::Result<()> {
    let (title, muted, warning) = (out.style(TITLE), out.style(MUTED), out.style(WARNING));
    if messages.is_empty() {
        writeln!(out.writer, "{muted}no data was exchanged{muted:#}")?;
    }
    for message in messages {
        let (from, to) = if message.from_client { (client, server) } else { (server, client) };
        let size = message.data.len();
        writeln!(
            out.writer,
            "{title}{from} → {to}{title:#}  {muted}packet {}, {size} bytes{muted:#}",
            message.packet
        )?;
        if message.gap > 0 {
            writeln!(out.writer, "{warning}{} bytes were not captured{warning:#}", message.gap)?;
        }
        for line in &message.head {
            writeln!(out.writer, "{muted}│{muted:#} {line}")?;
        }
        if !message.head.is_empty() && !message.data.is_empty() {
            writeln!(out.writer, "{muted}│{muted:#}")?;
        }
        match std::str::from_utf8(&message.data) {
            Ok("") => {}
            Ok(text) if is_readable(text) => {
                // The mark tells what was said from our own lines, which it could imitate.
                for line in text.trim_end().split('\n') {
                    let line = readable_line(line);
                    writeln!(out.writer, "{muted}│{muted:#} {line}")?;
                }
            }
            _ => hexadecimal(out, &message.data)?,
        }
        writeln!(out.writer)?;
    }
    Ok(())
}

/// Only plain text goes to the terminal as such: control characters could act on it. A
/// carriage return is only accepted before a line feed, since alone it lets the text that
/// follows overwrite the line.
fn is_readable(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let is_accepted = match c {
            '\n' | '\t' => true,
            '\r' => chars.peek() == Some(&'\n'),
            _ => !c.is_control(),
        };
        if !is_accepted {
            return false;
        }
    }
    true
}

/// A line of readable text without its line ending, invisible characters made visible.
fn readable_line(line: &str) -> String {
    let line = line.strip_suffix('\r').unwrap_or(line);
    let parts = line.split('\t').map(escaped);
    parts.collect::<Vec<_>>().join("\t")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lone_carriage_return_is_not_readable() {
        assert!(is_readable("GET / HTTP/1.1\r\n\tHost: é\r\n\r\n"));
        for text in ["paid\rfree", "a\r\r\n", "\rb\r\n", "a\r", "\u{1b}[2J", "\u{9b}2J"] {
            assert!(!is_readable(text), "{text:?}");
        }
    }

    #[test]
    fn invisible_characters_are_shown() {
        assert_eq!(readable_line("a\tb\u{202e}c\r"), "a\tb\\u{202e}c");
    }
}
