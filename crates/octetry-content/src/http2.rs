//! Messages of an HTTP/2 connection (RFC 9113).

use crate::{
    bytes::{Reader, Side},
    compression::decompress,
    hpack::Decoder,
};
use std::collections::BTreeMap;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const HEADER: usize = 9;
/// Decoded headers kept for one direction.
const MAX_HEADERS: usize = 8 << 20;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const PUSH_PROMISE: u8 = 5;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 0x01;
const END_HEADERS: u8 = 0x04;
const PADDED: u8 = 0x08;
const PRIORITY: u8 = 0x20;

/// One header. Bytes are kept as sent: nothing guarantees text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// Name, in lower case. It starts with `:` for the parts of the first line of HTTP/1.
    pub name: Vec<u8>,
    /// Value.
    pub value: Vec<u8>,
}

/// Request or response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Packet that brought its headers.
    pub packet: u64,
    /// Number shared by a request and its response.
    pub stream: u32,
    /// Headers, then trailers.
    pub headers: Vec<Header>,
    /// Content, as sent: it is often compressed.
    pub body: Vec<u8>,
    /// The sender said that nothing follows.
    pub complete: bool,
}

impl Message {
    /// Content, decompressed if the sender compressed it: at most `max` bytes. `None` if it was
    /// sent as is, or if the compression is not known.
    pub fn decompressed(&self, max: usize) -> Option<Vec<u8>> {
        decompress(std::str::from_utf8(self.header("content-encoding")?).ok()?, &self.body, max)
    }
    /// Value of the first header with this name.
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        let header = self.headers.iter().find(|header| header.name == name.as_bytes())?;
        Some(&header.value)
    }
}

/// Messages of both sides, in the order of their headers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Http2 {
    /// Requests of the client.
    pub client: Vec<Message>,
    /// Responses of the server, and the requests it announces in advance.
    pub server: Vec<Message>,
    /// The rest could not be read.
    pub incomplete: bool,
}

/// True if these first bytes of a client start an HTTP/2 connection.
pub fn is_http2(bytes: &[u8]) -> bool {
    bytes.starts_with(PREFACE)
}

/// True if a server opens an HTTP/2 connection: it always starts with its settings.
pub fn is_http2_server(bytes: &[u8]) -> bool {
    matches!(bytes, [0, 0, _, 4, 0, 0, 0, 0, 0, ..])
}

/// Separates the messages of an HTTP/2 connection, which are sent in pieces and interleaved.
pub fn read_http2(client: &Side, server: &Side) -> Http2 {
    let (from_client, client_broken) = read(client, PREFACE.len());
    let (from_server, server_broken) = read(server, 0);
    Http2 {
        client: from_client,
        server: from_server,
        incomplete: client_broken || server_broken || client.is_cut() || server.is_cut(),
    }
}

struct Frame<'a> {
    kind: u8,
    flags: u8,
    stream: u32,
    payload: &'a [u8],
}

fn frame<'a>(input: &mut Reader<'a>) -> Option<Frame<'a>> {
    let mut next = *input;
    let len = next.u24()?;
    let (kind, flags) = (next.u8()?, next.u8()?);
    let stream = u32::from_be_bytes(next.array()?) & 0x7FFF_FFFF;
    let payload = next.take(len)?;
    *input = next;
    Some(Frame { kind, flags, stream, payload })
}

/// Payload without its padding, nor its priority.
fn content<'a>(frame: &Frame<'a>) -> Option<&'a [u8]> {
    let mut input = Reader(frame.payload);
    let padding = if frame.flags & PADDED != 0 { input.u8()? } else { 0 };
    if frame.kind == HEADERS && frame.flags & PRIORITY != 0 {
        input.take(5)?;
    }
    input.0.get(..input.0.len().checked_sub(padding.into())?)
}

/// Headers whose end has not come yet.
struct Block {
    stream: u32,
    packet: u64,
    bytes: Vec<u8>,
    ends_stream: bool,
}

#[derive(Default)]
struct Direction {
    decoder: Decoder,
    messages: Vec<Message>,
    /// Message in progress of each stream.
    open: BTreeMap<u32, usize>,
    pending: Option<Block>,
}

/// Messages, and whether something could not be read.
fn read(side: &Side, start: usize) -> (Vec<Message>, bool) {
    let mut input = Reader(side.bytes().get(start..).unwrap_or_default());
    let mut direction = Direction::default();
    let mut budget = MAX_HEADERS;
    let mut broken = false;
    let total = side.bytes().len();
    loop {
        let at = total - input.0.len();
        let Some(frame) = frame(&mut input) else { break };
        // Headers are compressed from what came before: nothing is right after an error.
        if direction.accept(&frame, side.packet_at(at + HEADER - 1), &mut budget).is_none() {
            broken = true;
            break;
        }
    }
    broken |= !input.0.is_empty() || direction.pending.is_some();
    (direction.messages, broken)
}

impl Direction {
    fn accept(&mut self, frame: &Frame<'_>, packet: u64, budget: &mut usize) -> Option<()> {
        if let Some(mut block) = self.pending.take() {
            if frame.kind != CONTINUATION || frame.stream != block.stream {
                return None;
            }
            block.bytes.extend_from_slice(frame.payload);
            return self.block(block, frame.flags, budget);
        }
        let ends_stream = frame.flags & END_STREAM != 0;
        match frame.kind {
            HEADERS => {
                let bytes = content(frame)?.to_vec();
                let block = Block { stream: frame.stream, packet, bytes, ends_stream };
                self.block(block, frame.flags, budget)
            }
            PUSH_PROMISE => {
                let mut input = Reader(content(frame)?);
                let stream = u32::from_be_bytes(input.array()?) & 0x7FFF_FFFF;
                let block = Block { stream, packet, bytes: input.0.to_vec(), ends_stream: true };
                self.block(block, frame.flags, budget)
            }
            DATA => {
                let bytes = content(frame)?;
                let index = self.open.get(&frame.stream).copied();
                if let Some(message) = index.and_then(|index| self.messages.get_mut(index)) {
                    message.body.extend_from_slice(bytes);
                    if ends_stream {
                        self.end(frame.stream);
                    }
                }
                Some(())
            }
            RST_STREAM => {
                self.open.remove(&frame.stream);
                Some(())
            }
            CONTINUATION => None,
            _ => Some(()),
        }
    }

    fn block(&mut self, block: Block, flags: u8, budget: &mut usize) -> Option<()> {
        if flags & END_HEADERS == 0 {
            self.pending = Some(block);
            return Some(());
        }
        let headers = self.decoder.decode(&block.bytes, budget)?;
        let starts = headers.iter().any(|header| header.name.starts_with(b":"));
        let index = self.open.get(&block.stream).copied().filter(|_| !starts);
        if let Some(message) = index.and_then(|index| self.messages.get_mut(index)) {
            message.headers.extend(headers);
        } else {
            self.open.insert(block.stream, self.messages.len());
            self.messages.push(Message {
                packet: block.packet,
                stream: block.stream,
                headers,
                body: Vec::new(),
                complete: false,
            });
        }
        if block.ends_stream {
            self.end(block.stream);
        }
        Some(())
    }

    fn end(&mut self, stream: u32) {
        let index = self.open.remove(&stream);
        if let Some(message) = index.and_then(|index| self.messages.get_mut(index)) {
            message.complete = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
        [&len[1..], &[kind, flags], &stream.to_be_bytes(), payload].concat()
    }

    fn side(start: &[u8], frames: &[Vec<u8>]) -> Side {
        let mut side = Side::default();
        side.push(1, start);
        for (packet, frame) in (2..).zip(frames) {
            side.push(packet, frame);
        }
        side
    }

    /// Two requests whose pieces are interleaved, with padding, priority and trailers.
    #[test]
    fn interleaved_messages_are_separated() {
        let client = side(
            PREFACE,
            &[
                raw(4, 0, 0, &[]),
                raw(HEADERS, END_HEADERS | PRIORITY, 1, &[0, 0, 0, 0, 9, 0x83, 0x84]),
                raw(HEADERS, END_STREAM, 3, &[0x82]),
                raw(CONTINUATION, END_HEADERS, 3, &[0x85]),
                raw(DATA, PADDED, 1, b"\x02he\0\0"),
                raw(DATA, 0, 1, b"llo"),
                raw(HEADERS, END_HEADERS | END_STREAM, 1, &[0x00, 1, b'x', 1, b'y']),
            ],
        );
        let server = side(
            &[],
            &[
                raw(HEADERS, END_HEADERS, 1, &[0x08, 3, b'1', b'0', b'3']),
                raw(HEADERS, END_HEADERS | END_STREAM, 1, &[0x88]),
            ],
        );
        let http = read_http2(&client, &server);
        assert!(!http.incomplete);
        let [post, get] = &http.client[..] else { panic!("{http:?}") };
        assert_eq!((post.packet, post.stream, post.complete), (3, 1, true));
        assert_eq!(post.body, b"hello");
        assert_eq!(post.header(":method"), Some(b"POST".as_slice()));
        assert_eq!(post.header("x"), Some(b"y".as_slice()));
        assert_eq!((get.packet, get.header(":path")), (4, Some(b"/index.html".as_slice())));
        // An early hint, then the response.
        assert_eq!(http.server.len(), 2);
        assert_eq!(http.server[1].header(":status"), Some(b"200".as_slice()));
    }

    #[test]
    fn errors_are_reported() {
        for frames in [
            vec![raw(CONTINUATION, 0, 1, &[])],
            vec![raw(HEADERS, 0, 1, &[0x82])],
            vec![raw(HEADERS, 0, 1, &[0x82]), raw(DATA, 0, 1, &[])],
            vec![raw(DATA, PADDED, 1, &[4, 0])],
            vec![vec![0, 0, 9, 0]],
        ] {
            assert!(read_http2(&side(PREFACE, &frames), &Side::default()).incomplete, "{frames:?}");
        }
    }
}
