//! Contract with the interface (`src/backend/types.ts`).

use serde::{Deserialize, Serialize};

/// Error shown to the user.
#[derive(Debug, Serialize)]
pub struct AppError {
    pub code: &'static str,
    pub message: String,
}

impl AppError {
    pub fn new(code: &'static str, message: impl ToString) -> Self {
        Self { code, message: message.to_string() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Loading,
    Ready,
    Live,
    Damaged,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub session: u64,
    pub name: String,
    pub state: State,
    pub error: Option<String>,
    pub packets: u64,
    pub problems: u64,
    pub truncated: u64,
    pub bytes: u64,
    pub read_bytes: u64,
    pub file_bytes: u64,
    pub duration: f64,
    pub protocols: Vec<ProtocolCount>,
    pub dropped: Option<u64>,
    pub unsaved: bool,
    /// Packets can be told incoming or outgoing.
    pub directed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ProtocolCount {
    pub name: &'static str,
    pub count: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Query {
    pub text: String,
    pub problems: bool,
    pub protocol: Option<String>,
    pub conversation: Option<u32>,
    pub way: Option<Way>,
}

/// Seen from this computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Way {
    In,
    Out,
}

#[derive(Debug, Clone, Serialize)]
pub struct FilterStatus {
    pub session: u64,
    pub generation: u64,
    pub text: String,
    pub matched: usize,
    pub scanned: usize,
    pub done: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Note,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Saved {
    pub packets: u64,
    /// Packets whose time does not fit in the file format.
    pub clamped: u64,
}

#[derive(Debug, Serialize)]
pub struct Row {
    pub number: u64,
    pub time: String,
    pub source: String,
    pub destination: String,
    /// Known only for a live capture.
    pub way: Option<Way>,
    pub protocol: &'static str,
    pub length: u32,
    /// What happens in plain words, then in the terms of the protocol.
    pub headline: String,
    pub info: String,
    pub severity: Option<Level>,
    pub problem: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Field {
    pub id: u32,
    pub name: &'static str,
    pub label: &'static str,
    pub value: String,
    pub start: u32,
    pub end: u32,
    pub help: Option<&'static str>,
    pub children: Vec<Field>,
}

#[derive(Debug, Serialize)]
pub struct Layer {
    pub name: &'static str,
    pub short: &'static str,
    pub help: Option<&'static str>,
    pub start: u32,
    pub end: u32,
    pub fields: Vec<Field>,
}

#[derive(Debug, Serialize)]
pub struct Problem {
    pub severity: Level,
    pub protocol: Option<&'static str>,
    pub text: String,
    pub help: String,
    pub start: u32,
    pub end: u32,
}

#[derive(Debug, Serialize)]
pub struct PacketDetail {
    pub number: u64,
    pub time: String,
    pub epoch: f64,
    pub length: u32,
    pub captured: usize,
    pub summary: String,
    pub protocol: &'static str,
    pub layers: Vec<Layer>,
    pub problems: Vec<Problem>,
    pub hex: String,
    pub conversation: Option<u32>,
    /// Known only for a live capture, and only for sure.
    pub program: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Timeline {
    pub counts: Vec<u32>,
    pub problems: Vec<u32>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConversationRow {
    pub id: u32,
    pub transport: String,
    pub client: String,
    pub server: String,
    pub service: Option<&'static str>,
    pub sent_packets: u64,
    pub sent_bytes: u64,
    pub received_packets: u64,
    pub received_bytes: u64,
    pub start: f64,
    pub duration: f64,
    /// The opening was not captured: which side is the client is a guess.
    pub guessed: bool,
    pub state: Option<&'static str>,
    /// Known only for a live capture, and only for sure.
    pub program: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Conversations {
    pub items: Vec<ConversationRow>,
    pub total: usize,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamChunk {
    pub from_client: bool,
    pub packet: u64,
    pub gap: u64,
    pub size: usize,
    /// `None` when the bytes are not text.
    pub text: Option<String>,
    /// HTTP/2 request or response, whose content is `text`.
    pub http: Option<HttpHead>,
}

#[derive(Debug, Serialize)]
pub struct HttpHead {
    /// `GET https://host/path`, or `200`.
    pub title: String,
    pub headers: Vec<(String, String)>,
}

/// What stands between the user and the content of an encrypted exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Lock {
    /// Decrypted.
    Open,
    /// No key file was chosen.
    NoFile,
    /// The file says nothing about this connection.
    NoKeys,
    NoHandshake,
    /// Version or cipher suite that octetry does not decrypt.
    Unsupported,
    WrongKeys,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Stream {
    pub client: String,
    pub server: String,
    /// Name announced in a TLS Client Hello, even spread over several segments.
    pub server_name: Option<String>,
    pub chunks: Vec<StreamChunk>,
    pub truncated: bool,
    /// `None` when the exchange is not encrypted with TLS.
    pub lock: Option<Lock>,
    /// Some data could not be read, besides the holes shown.
    pub incomplete: bool,
    /// Another connection used the same ports: its data may be missing.
    pub mixed: bool,
}

#[derive(Debug, Serialize)]
pub struct Interface {
    pub name: String,
    pub label: String,
    pub addresses: Vec<String>,
    pub loopback: bool,
    pub up: bool,
    /// Traffic to the internet goes through it.
    pub internet: bool,
}

#[derive(Debug, Serialize)]
pub struct Suggestion {
    pub name: &'static str,
    pub label: String,
}
