//! Who talked to whom, and what was said.

use super::{Session, new_flows, seconds};
use crate::{
    dto::{AppError, ConversationRow, Conversations, Stream, StreamChunk},
    present,
    source::ReadAhead,
};
use octetry_analysis::Input;
use octetry_core::{Detail, Dissection, Timestamp};
use octetry_reassembly::{
    Conversation, ConversationId, Direction, Endpoint, Recorded, StreamEvent, StreamRecorder,
    TcpClose, TcpReassembler, Transport,
};

/// Data kept to show an exchange.
const STREAM_LIMIT: usize = 1 << 20;
const MAX_STREAM_CHUNKS: usize = 2000;

impl Session {
    pub fn conversations(&self) -> Conversations {
        const MAX_ROWS: usize = 5000;
        let data = self.data();
        let all = data.conversations.conversations();
        let mut kept: Vec<&Conversation> = all.iter().collect();
        if kept.len() > MAX_ROWS {
            // The heaviest ones are what someone looks for in a crowd.
            kept.sort_by_key(|c| std::cmp::Reverse(c.a_to_b.bytes + c.b_to_a.bytes));
            kept.truncate(MAX_ROWS);
        }
        let Some(first) = data.earliest else {
            return Conversations { items: Vec::new(), total: 0 };
        };
        let items =
            kept.into_iter().map(|c| conversation_row(c, first, self.program(c.id.0))).collect();
        Conversations { items, total: all.len() }
    }

    /// Data exchanged in a conversation, put back in order.
    pub fn stream(&self, id: u32) -> Result<Stream, AppError> {
        let id = ConversationId(id);
        let (conversation, positions) = {
            let data = self.data();
            let conversation =
                data.conversations.get(id).cloned().ok_or_else(|| {
                    AppError::new("conversation", "this conversation does not exist")
                })?;
            let marks = data.marks.iter().enumerate();
            let positions: Vec<usize> =
                marks.filter(|(_, m)| m.conversation == id.0).map(|(i, _)| i).collect();
            (conversation, positions)
        };
        let mut source = self.source(ReadAhead::sequential)?;
        let mut buffer = Vec::new();
        let mut dissection = Dissection::default();
        let mut recorder = StreamRecorder::new(STREAM_LIMIT);
        let mut reassembler = TcpReassembler::default();
        let mut flows = new_flows()?;
        let mut datagrams = Vec::new();
        let mut size = 0;
        for position in positions {
            if recorder.is_truncated() || size > STREAM_LIMIT {
                break;
            }
            let Some((packet, ..)) = self.read(&mut source, position, &mut buffer)? else { break };
            let view = self.engine.dissect(packet, Detail::Fields, &mut dissection);
            flows.push(packet, view, |unit, _| match unit {
                Input::Tcp(info, segment) => {
                    let direction = direction_of(&conversation, info.source);
                    let sink = &mut |event: StreamEvent<'_>| {
                        recorder.record(&event);
                    };
                    reassembler.push(id, direction, &segment, sink);
                }
                Input::Datagram(info, payload) if !payload.is_empty() => {
                    size += payload.len();
                    let direction = direction_of(&conversation, info.source);
                    datagrams.push(chunk(&conversation, direction, info.number, 0, payload));
                }
                _ => {}
            });
        }
        reassembler.finish(&mut |event| recorder.record(&event));
        let sender = |direction| present::endpoint(conversation.sender(direction));
        let client = conversation.initiator;
        let sent = recorder.runs(client);
        let start = sent.first().map(Vec::as_slice).unwrap_or_default();
        let server_name = octetry_protocols::tls::client_hello_sni(start).map(str::to_owned);
        // Some encrypted bytes look like letters: a TLS handshake settles the question.
        let encrypted = matches!(start, [0x16, 3, 0..=4, ..]);
        let mut chunks = datagrams;
        let mut gaps = [0, 0];
        for item in recorder.dialogue() {
            match item {
                Recorded::Data { direction, data, packet, .. } => {
                    let gap = std::mem::take(gap_of(&mut gaps, *direction));
                    chunks.push(chunk(&conversation, *direction, *packet, gap, data));
                }
                Recorded::Gap { direction, len, .. } => *gap_of(&mut gaps, *direction) += len,
            }
        }
        let truncated =
            recorder.is_truncated() || size > STREAM_LIMIT || chunks.len() > MAX_STREAM_CHUNKS;
        chunks.truncate(MAX_STREAM_CHUNKS);
        if encrypted {
            chunks.iter_mut().for_each(|chunk| chunk.text = None);
        }
        Ok(Stream {
            client: sender(client),
            server: sender(client.reverse()),
            server_name,
            chunks,
            truncated,
            mixed: conversation.tcp.is_some_and(|tcp| tcp.conflicting_syn() > 0),
        })
    }
}

fn direction_of(conversation: &Conversation, source: Endpoint) -> Direction {
    if source == conversation.a { Direction::AToB } else { Direction::BToA }
}

fn gap_of(gaps: &mut [u64; 2], direction: Direction) -> &mut u64 {
    let [a, b] = gaps;
    if direction == Direction::AToB { a } else { b }
}

fn chunk(
    conversation: &Conversation,
    direction: Direction,
    packet: u64,
    gap: u64,
    data: &[u8],
) -> StreamChunk {
    StreamChunk {
        from_client: direction == conversation.initiator,
        packet,
        gap,
        size: data.len(),
        text: present::readable(data),
    }
}

fn conversation_row(
    conversation: &Conversation,
    first: Timestamp,
    program: Option<String>,
) -> ConversationRow {
    let client = conversation.initiator;
    let (sent, received) = (conversation.traffic(client), conversation.traffic(client.reverse()));
    let server = conversation.sender(client.reverse());
    let state = conversation.tcp.map(|tcp| match tcp.close() {
        TcpClose::Reset(_) => "reset",
        TcpClose::Fin => "closed",
        TcpClose::HalfClosed(_) => "closing",
        TcpClose::Open if tcp.handshake_seen() => "open",
        TcpClose::Open => "partial",
    });
    ConversationRow {
        id: conversation.id.0,
        transport: match conversation.transport {
            Transport::TCP => "TCP".to_owned(),
            Transport::UDP => "UDP".to_owned(),
            Transport(other) => format!("IP {other}"),
        },
        client: present::endpoint(conversation.sender(client)),
        server: present::endpoint(server),
        service: present::service(conversation.transport, server.port),
        sent_packets: sent.packets,
        sent_bytes: sent.bytes,
        received_packets: received.packets,
        received_bytes: received.bytes,
        start: seconds(first, conversation.first_seen),
        duration: seconds(conversation.first_seen, conversation.last_seen),
        guessed: conversation.transport == Transport::TCP && !conversation.initiator_known,
        state,
        program,
    }
}
