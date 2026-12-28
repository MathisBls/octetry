use octetry_content::{
    KeyLog, Message, Obstacle, Piece, Side, decrypt, is_http2, is_http2_server, is_tls, read_http2,
};
use octetry_reassembly::{Direction, Recorded, StreamRecorder};

/// Largest key log read. Browsers append to it for months if nobody deletes it.
pub const MAX_KEY_LOG: u64 = 64 << 20;

/// What a TCP conversation holds under its encryption, if any.
#[derive(Debug)]
pub enum Exchange {
    /// Neither TLS nor HTTP/2: the recorded bytes are all there is to show.
    Plain,
    /// Encrypted with TLS. The reason is absent when no key log was given.
    Locked(Option<Obstacle>),
    /// Decrypted, or HTTP/2 sent in clear.
    Open {
        /// It was encrypted.
        decrypted: bool,
        /// What was said, in the order of the packets.
        parts: Vec<Part>,
        /// Something after these parts could not be read.
        incomplete: bool,
    },
}

/// Something said by one side.
#[derive(Debug)]
pub struct Part {
    /// Said by the client.
    pub from_client: bool,
    /// Packet that brought it, or its end.
    pub packet: u64,
    /// What was said.
    pub content: Content,
}

/// Bytes, or a message with a known structure.
#[derive(Debug)]
pub enum Content {
    /// Bytes, as the program sent them.
    Bytes(Vec<u8>),
    /// HTTP/2 request or response.
    Http2 {
        /// Message, with its content decompressed if possible.
        message: Message,
        /// Size on the network of a content that was decompressed.
        compressed: Option<usize>,
    },
}

/// Looks under the encryption of a recorded conversation.
pub fn exchange(recorder: &StreamRecorder, client: Direction, keys: Option<&KeyLog>) -> Exchange {
    let (mut sent, mut received) = (Side::default(), Side::default());
    for item in recorder.items() {
        let (Recorded::Data { direction, .. } | Recorded::Gap { direction, .. }) = item;
        let side = if *direction == client { &mut sent } else { &mut received };
        match item {
            Recorded::Data { data, packet, .. } => side.push(*packet, data),
            Recorded::Gap { .. } => side.gap(),
        }
    }
    if is_http2(sent.bytes()) {
        let (parts, incomplete) = http2(&sent, &received);
        return Exchange::Open { decrypted: false, parts, incomplete };
    }
    if !is_tls(sent.bytes()) {
        return Exchange::Plain;
    }
    let Some(keys) = keys else { return Exchange::Locked(None) };
    let data = match decrypt(keys, &sent, &received) {
        Ok(data) => data,
        Err(obstacle) => return Exchange::Locked(Some(obstacle)),
    };
    let (sent, received) = (side(&data.client), side(&data.server));
    // Browsers open connections in advance, and may never use them.
    let unused = sent.bytes().is_empty() && is_http2_server(received.bytes());
    if unused || is_http2(sent.bytes()) {
        let (parts, incomplete) = http2(&sent, &received);
        return Exchange::Open {
            decrypted: true,
            parts,
            incomplete: incomplete || data.incomplete,
        };
    }
    let bytes = |from_client| {
        move |piece: Piece| Part {
            from_client,
            packet: piece.packet,
            content: Content::Bytes(piece.data),
        }
    };
    let mut parts: Vec<_> = data.client.into_iter().map(bytes(true)).collect();
    parts.extend(data.server.into_iter().map(bytes(false)));
    // Stable: each side keeps its order.
    parts.sort_by_key(|part| part.packet);
    Exchange::Open { decrypted: true, parts, incomplete: data.incomplete }
}

fn side(pieces: &[Piece]) -> Side {
    let mut side = Side::default();
    pieces.iter().for_each(|piece| side.push(piece.packet, &piece.data));
    side
}

/// Decompressed content kept for a whole conversation: a few bytes can stand for gigabytes.
const MAX_DECOMPRESSED: usize = 32 << 20;

fn http2(client: &Side, server: &Side) -> (Vec<Part>, bool) {
    let messages = read_http2(client, server);
    let part = |from_client| {
        move |message: Message| Part {
            from_client,
            packet: message.packet,
            content: Content::Http2 { message, compressed: None },
        }
    };
    let mut parts: Vec<_> = messages.client.into_iter().map(part(true)).collect();
    parts.extend(messages.server.into_iter().map(part(false)));
    parts.sort_by_key(|part| part.packet);
    let mut left = MAX_DECOMPRESSED;
    for part in &mut parts {
        if let Content::Http2 { message, compressed } = &mut part.content
            && let Some(body) = message.decompressed(left)
        {
            left -= body.len();
            *compressed = Some(std::mem::replace(&mut message.body, body).len());
        }
    }
    (parts, messages.incomplete)
}

/// First line of an HTTP/2 message, as a person would say it: `GET https://host/path` or
/// `404 Not Found`. HTTP/2 only sends the number. The result comes from the network: control characters are not removed.
pub fn title(message: &Message) -> String {
    let text = |name| message.header(name).map(String::from_utf8_lossy).unwrap_or_default();
    match message.header(":status") {
        Some(status) => format!("{} {}", text(":status"), reason(status)).trim_end().to_owned(),
        None if message.header(":path").is_none() => {
            format!("{} {}", text(":method"), text(":authority"))
        }
        None => {
            let scheme = text(":scheme");
            format!("{} {scheme}://{}{}", text(":method"), text(":authority"), text(":path"))
        }
    }
}

/// Name of a status (RFC 9110, section 15, and RFC 6585, 8297), or nothing if it is rare.
fn reason(status: &[u8]) -> &'static str {
    match status {
        b"101" => "Switching Protocols",
        b"103" => "Early Hints",
        b"200" => "OK",
        b"201" => "Created",
        b"202" => "Accepted",
        b"204" => "No Content",
        b"206" => "Partial Content",
        b"301" => "Moved Permanently",
        b"302" => "Found",
        b"303" => "See Other",
        b"304" => "Not Modified",
        b"307" => "Temporary Redirect",
        b"308" => "Permanent Redirect",
        b"400" => "Bad Request",
        b"401" => "Unauthorized",
        b"403" => "Forbidden",
        b"404" => "Not Found",
        b"405" => "Method Not Allowed",
        b"409" => "Conflict",
        b"410" => "Gone",
        b"429" => "Too Many Requests",
        b"500" => "Internal Server Error",
        b"502" => "Bad Gateway",
        b"503" => "Service Unavailable",
        b"504" => "Gateway Timeout",
        _ => "",
    }
}
