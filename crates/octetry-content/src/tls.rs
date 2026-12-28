//! Decryption of TLS 1.2 (RFC 5246, 5288, 7905) and TLS 1.3 (RFC 8446).

use crate::{
    bytes::{Piece, Reader, Side},
    keylog::{KeyLog, Label},
};
use aes_gcm::{
    Aes128Gcm, Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};

const CHANGE_CIPHER_SPEC: u8 = 20;
const HANDSHAKE: u8 = 22;
const APPLICATION_DATA: u8 = 23;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const FINISHED: u8 = 20;
const KEY_UPDATE: u8 = 24;

const SUPPORTED_VERSIONS: u16 = 43;
const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;

const HEADER: usize = 5;
/// Largest record: 2^14 bytes, plus the expansion TLS 1.2 allows.
const MAX_RECORD: usize = 16_384 + 2_048;

/// `random` of a ServerHello that is a HelloRetryRequest (RFC 8446, 4.1.3).
const RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Why a conversation cannot be decrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Obstacle {
    /// The first messages, which are needed, were not captured.
    NoHandshake,
    /// The key log says nothing about this connection.
    NoKeys,
    /// This version of TLS is not handled.
    Version(u16),
    /// This cipher suite is not handled.
    Cipher(u16),
    /// The keys do not fit the data.
    WrongKeys,
}

/// Application data of a TLS conversation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Decrypted {
    /// Data of the client, one piece per record. The packet is the one that completed it.
    pub client: Vec<Piece>,
    /// Data of the server.
    pub server: Vec<Piece>,
    /// Some data could not be read after what is given here: a hole in the capture, or records
    /// that no key opens.
    pub incomplete: bool,
}

/// True if these first bytes of a client start a TLS handshake.
pub fn is_tls(bytes: &[u8]) -> bool {
    matches!(bytes, [HANDSHAKE, 3, 0..=4, _, _, CLIENT_HELLO, ..])
}

/// Decrypts what both sides sent, with the secrets of the key log.
pub fn decrypt(keys: &KeyLog, client: &Side, server: &Side) -> Result<Decrypted, Obstacle> {
    let random = client_random(client.bytes()).ok_or(Obstacle::NoHandshake)?;
    let hello = server_hello(server.bytes()).ok_or(Obstacle::NoHandshake)?;
    let suite = Suite::find(hello.version, hello.cipher)?;
    let sides = [client, server];
    let results = if hello.version == TLS13 {
        let labels: [&[Label]; 2] = [
            &[Label::ClientEarly, Label::ClientHandshake, Label::ClientTraffic],
            &[Label::ServerHandshake, Label::ServerTraffic],
        ];
        let mut results = Vec::new();
        for (side, labels) in sides.into_iter().zip(labels) {
            let epochs: Vec<_> = labels
                .iter()
                .filter_map(|&label| {
                    // The secret is as long as the hash of the suite.
                    let secret = keys.get(&random, label)?;
                    (secret.len() == suite.hash.len()).then(|| Epoch::new(label, suite, secret))?
                })
                .collect();
            if !epochs.iter().any(|epoch| epoch.is_traffic()) {
                return Err(Obstacle::NoKeys);
            }
            results.push(read_13(side, suite, epochs));
        }
        results
    } else {
        let master = keys.get(&random, Label::Master).ok_or(Obstacle::NoKeys)?;
        let (client_key, server_key) =
            suite.keys_12(master, &random, &hello.random).ok_or(Obstacle::WrongKeys)?;
        vec![read_12(client, &client_key), read_12(server, &server_key)]
    };
    // Keys that open nothing are not the right ones, whatever the file says.
    if results.iter().any(|read| read.refused) && results.iter().all(|read| read.opened == 0) {
        return Err(Obstacle::WrongKeys);
    }
    let incomplete =
        sides.iter().any(|side| side.is_cut()) || results.iter().any(|read| read.refused);
    let mut data = results.into_iter().map(|read| read.data);
    let (client, server) = (data.next().unwrap_or_default(), data.next().unwrap_or_default());
    Ok(Decrypted { client, server, incomplete })
}

/// One record, with its header.
struct Record<'a> {
    kind: u8,
    header: &'a [u8],
    body: &'a [u8],
    /// Position of its last byte.
    last: usize,
}

struct Records<'a> {
    bytes: &'a [u8],
    at: usize,
}

/// Records until the first incomplete or impossible one.
fn records(bytes: &[u8]) -> Records<'_> {
    Records { bytes, at: 0 }
}

impl<'a> Iterator for Records<'a> {
    type Item = Record<'a>;
    fn next(&mut self) -> Option<Record<'a>> {
        let rest = self.bytes.get(self.at..)?;
        let &[kind @ 20..=24, 3, _, high, low, ..] = rest else { return None };
        let len = usize::from(u16::from_be_bytes([high, low]));
        if len > MAX_RECORD {
            return None;
        }
        let (header, body) = rest.get(..HEADER + len)?.split_at_checked(HEADER)?;
        self.at += HEADER + len;
        Some(Record { kind, header, body, last: self.at - 1 })
    }
}

/// Handshake messages sent in clear at the beginning, joined.
fn clear_handshake(bytes: &[u8]) -> Vec<u8> {
    let clear = records(bytes).take_while(|record| record.kind == HANDSHAKE);
    // A hello can span records, but the certificates that may follow are of no use.
    clear.take(8).flat_map(|record| record.body.iter().copied()).collect()
}

/// Next handshake message: its type and its body.
fn message<'a>(input: &mut Reader<'a>) -> Option<(u8, &'a [u8])> {
    let kind = input.u8()?;
    let len = input.u24()?;
    Some((kind, input.take(len)?))
}

fn client_random(bytes: &[u8]) -> Option<[u8; 32]> {
    let handshake = clear_handshake(bytes);
    let (CLIENT_HELLO, body) = message(&mut Reader(&handshake))? else { return None };
    let mut body = Reader(body);
    body.u16()?;
    body.array()
}

struct ServerHello {
    random: [u8; 32],
    version: u16,
    cipher: u16,
}

fn server_hello(bytes: &[u8]) -> Option<ServerHello> {
    // The change of cipher that follows a HelloRetryRequest means nothing (RFC 8446, D.4).
    let clear = records(bytes).filter(|record| record.kind != CHANGE_CIPHER_SPEC);
    let handshake: Vec<u8> = clear
        .take_while(|record| record.kind == HANDSHAKE)
        .take(8)
        .flat_map(|record| record.body.iter().copied())
        .collect();
    let mut input = Reader(&handshake);
    while let Some((kind, body)) = message(&mut input) {
        let hello = (kind == SERVER_HELLO).then(|| parse_server_hello(body)).flatten();
        if let Some(hello) = hello.filter(|hello| hello.random != RETRY_RANDOM) {
            return Some(hello);
        }
    }
    None
}

fn parse_server_hello(body: &[u8]) -> Option<ServerHello> {
    let mut input = Reader(body);
    let mut version = input.u16()?;
    let random = input.array()?;
    input.short()?;
    let cipher = input.u16()?;
    input.u8()?;
    let mut extensions = Reader(input.long().unwrap_or_default());
    while let (Some(kind), Some(data)) = (extensions.u16(), extensions.long()) {
        if kind == SUPPORTED_VERSIONS {
            version = Reader(data).u16()?;
        }
    }
    Some(ServerHello { random, version, cipher })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    const fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }
    /// HMAC of the parts, joined. `None` cannot happen: HMAC takes keys of any size.
    fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Option<Vec<u8>> {
        fn run<M: Mac + hmac::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Option<Vec<u8>> {
            let mut mac = <M as hmac::KeyInit>::new_from_slice(key).ok()?;
            parts.iter().for_each(|part| mac.update(part));
            Some(mac.finalize().into_bytes().to_vec())
        }
        match self {
            Self::Sha256 => run::<Hmac<Sha256>>(key, parts),
            Self::Sha384 => run::<Hmac<Sha384>>(key, parts),
        }
    }
    /// HKDF-Expand-Label with an empty context (RFC 8446, 7.1; RFC 5869, 2.3).
    fn expand_label(self, secret: &[u8], label: &str, len: u8) -> Option<Vec<u8>> {
        let size = u8::try_from(label.len() + 6).ok()?;
        let info = [&[0, len, size], b"tls13 ".as_slice(), label.as_bytes(), &[0]].concat();
        let (mut out, mut block) = (Vec::new(), Vec::new());
        for counter in 1..=u8::MAX {
            if out.len() >= len.into() {
                break;
            }
            block = self.hmac(secret, &[&block, &info, &[counter]])?;
            out.extend_from_slice(&block);
        }
        out.truncate(len.into());
        Some(out)
    }
    /// Pseudorandom function of TLS 1.2 (RFC 5246, section 5).
    fn prf(self, secret: &[u8], seed: &[&[u8]], len: usize) -> Option<Vec<u8>> {
        let seed = seed.concat();
        let mut chain = self.hmac(secret, &[&seed])?;
        let mut out = Vec::new();
        while out.len() < len {
            out.extend(self.hmac(secret, &[&chain, &seed])?);
            chain = self.hmac(secret, &[&chain])?;
        }
        out.truncate(len);
        Some(out)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Algorithm {
    Aes128,
    Aes256,
    ChaCha,
}

#[derive(Debug, Clone, Copy)]
struct Suite {
    algorithm: Algorithm,
    hash: Hash,
}

impl Suite {
    /// Suites of the IANA registry that use AES-GCM or ChaCha20-Poly1305.
    fn find(version: u16, cipher: u16) -> Result<Self, Obstacle> {
        use {Algorithm::*, Hash::*};
        let (algorithm, hash) = match (version, cipher) {
            (TLS13, 0x1301) => (Aes128, Sha256),
            (TLS13, 0x1302) => (Aes256, Sha384),
            (TLS13, 0x1303) => (ChaCha, Sha256),
            (TLS12, 0x009C | 0x009E | 0x00A8 | 0x00AA | 0xC02B | 0xC02F) => (Aes128, Sha256),
            (TLS12, 0x009D | 0x009F | 0x00A9 | 0x00AB | 0xC02C | 0xC030) => (Aes256, Sha384),
            (TLS12, 0xCCA8..=0xCCAE) => (ChaCha, Sha256),
            (TLS12 | TLS13, _) => return Err(Obstacle::Cipher(cipher)),
            _ => return Err(Obstacle::Version(version)),
        };
        Ok(Self { algorithm, hash })
    }

    const fn key_len(self) -> u8 {
        match self.algorithm {
            Algorithm::Aes128 => 16,
            Algorithm::Aes256 | Algorithm::ChaCha => 32,
        }
    }

    /// Keys of the client and of the server (RFC 5246, 6.3).
    fn keys_12(self, master: &[u8], client: &[u8], server: &[u8]) -> Option<(Key, Key)> {
        let key = usize::from(self.key_len());
        // AES-GCM sends the rest of its nonce with each record (RFC 5288, section 3).
        let iv = if self.algorithm == Algorithm::ChaCha { 12 } else { 4 };
        let block = self.hash.prf(master, &[b"key expansion", server, client], 2 * (key + iv))?;
        let mut block = Reader(&block);
        let (client_key, server_key) = (block.take(key)?, block.take(key)?);
        let (client_iv, server_iv) = (block.take(iv)?, block.take(iv)?);
        Some((Key::new(self, client_key, client_iv)?, Key::new(self, server_key, server_iv)?))
    }

    /// Key made from a secret (RFC 8446, 7.3).
    fn key_13(self, secret: &[u8]) -> Option<Key> {
        let key = self.hash.expand_label(secret, "key", self.key_len())?;
        Key::new(self, &key, &self.hash.expand_label(secret, "iv", 12)?)
    }
}

enum Cipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha(Box<ChaCha20Poly1305>),
}

struct Key {
    cipher: Cipher,
    iv: Vec<u8>,
}

impl Key {
    fn new(suite: Suite, key: &[u8], iv: &[u8]) -> Option<Self> {
        let cipher = match suite.algorithm {
            Algorithm::Aes128 => Cipher::Aes128(Box::new(Aes128Gcm::new_from_slice(key).ok()?)),
            Algorithm::Aes256 => Cipher::Aes256(Box::new(Aes256Gcm::new_from_slice(key).ok()?)),
            Algorithm::ChaCha => {
                Cipher::ChaCha(Box::new(ChaCha20Poly1305::new_from_slice(key).ok()?))
            }
        };
        Some(Self { cipher, iv: iv.to_vec() })
    }

    /// Implicit nonce: the fixed part combined with the record number.
    fn nonce(&self, sequence: u64) -> Option<[u8; 12]> {
        let mut nonce: [u8; 12] = self.iv.as_slice().try_into().ok()?;
        for (byte, number) in nonce.iter_mut().rev().zip(sequence.to_be_bytes().iter().rev()) {
            *byte ^= number;
        }
        Some(nonce)
    }

    /// `None` if the key does not open these bytes: the tag is always verified.
    fn open(&self, nonce: [u8; 12], msg: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let payload = Payload { msg, aad };
        match &self.cipher {
            Cipher::Aes128(cipher) => cipher.decrypt(&nonce.into(), payload),
            Cipher::Aes256(cipher) => cipher.decrypt(&nonce.into(), payload),
            Cipher::ChaCha(cipher) => cipher.decrypt(&nonce.into(), payload),
        }
        .ok()
    }

    fn open_12(&self, record: &Record<'_>, sequence: u64) -> Option<Vec<u8>> {
        const TAG: usize = 16;
        let mut body = Reader(record.body);
        let nonce = match self.cipher {
            Cipher::ChaCha(_) => self.nonce(sequence)?,
            _ => {
                let mut nonce = Reader(record.body);
                body.take(8)?;
                [self.iv.as_slice(), nonce.take(8)?].concat().try_into().ok()?
            }
        };
        let len = u16::try_from(body.0.len().checked_sub(TAG)?).ok()?;
        let version = record.header.get(..3)?;
        let aad = [&sequence.to_be_bytes(), version, &len.to_be_bytes()].concat();
        self.open(nonce, body.0, &aad)
    }
}

/// What was read from one side.
#[derive(Default)]
struct Read {
    data: Vec<Piece>,
    /// Records opened.
    opened: u64,
    /// Data was left out because no key opens it.
    refused: bool,
}

impl Read {
    fn keep(&mut self, side: &Side, record: &Record<'_>, data: Vec<u8>) {
        if !data.is_empty() {
            self.data.push(Piece { packet: side.packet_at(record.last), data });
        }
    }
}

fn read_12(side: &Side, key: &Key) -> Read {
    let mut read = Read::default();
    let mut sequence = None;
    for record in records(side.bytes()) {
        let Some(number) = sequence else {
            if record.kind == CHANGE_CIPHER_SPEC {
                sequence = Some(0);
            }
            continue;
        };
        // Records are numbered: once one is refused, the next ones cannot be opened. This also
        // happens when both sides agree on new keys.
        let Some(data) = key.open_12(&record, number) else {
            read.refused = true;
            break;
        };
        read.opened += 1;
        sequence = Some(number.saturating_add(1));
        if record.kind == APPLICATION_DATA {
            read.keep(side, &record, data);
        }
    }
    read
}

/// Period during which one key is used.
struct Epoch {
    label: Label,
    secret: Vec<u8>,
    key: Key,
    sequence: u64,
}

impl Epoch {
    fn new(label: Label, suite: Suite, secret: &[u8]) -> Option<Self> {
        Some(Self { label, secret: secret.to_vec(), key: suite.key_13(secret)?, sequence: 0 })
    }
    fn is_traffic(&self) -> bool {
        matches!(self.label, Label::ClientTraffic | Label::ServerTraffic)
    }
    /// Next key of the same side (RFC 8446, 7.2).
    fn update(&self, suite: Suite) -> Option<Self> {
        let len = u8::try_from(suite.hash.len()).ok()?;
        let secret = suite.hash.expand_label(&self.secret, "traffic upd", len)?;
        Self::new(self.label, suite, &secret)
    }
    fn open(&mut self, record: &Record<'_>) -> Option<Vec<u8>> {
        let nonce = self.key.nonce(self.sequence)?;
        let data = self.key.open(nonce, record.body, record.header)?;
        self.sequence = self.sequence.saturating_add(1);
        Some(data)
    }
}

fn read_13(side: &Side, suite: Suite, epochs: Vec<Epoch>) -> Read {
    let mut read = Read::default();
    let mut epochs = epochs.into_iter().peekable();
    let mut current = epochs.next();
    // End of a handshake message that continues in the next record.
    let mut handshake = Vec::new();
    for record in records(side.bytes()) {
        // The rest is in clear: hellos, and a change of cipher without meaning.
        if record.kind != APPLICATION_DATA {
            continue;
        }
        let Some(epoch) = &mut current else { break };
        let mut opened = epoch.open(&record);
        if opened.is_none()
            && let Some(next) = epochs.peek_mut()
        {
            // Either this key is over, or the log lacks the one of this record.
            opened = next.open(&record);
            if opened.is_some() {
                current = epochs.next();
                handshake.clear();
            }
        }
        let Some(mut data) = opened else {
            if current.as_ref().is_some_and(Epoch::is_traffic) && read.opened > 0 {
                read.refused = true;
                break;
            }
            // Early data that the server refused, or a handshake whose key is not in the log.
            read.refused = true;
            continue;
        };
        read.opened += 1;
        // The real type follows the data, then zeros that hide its size (RFC 8446, 5.4).
        while data.last() == Some(&0) {
            data.pop();
        }
        match data.pop() {
            Some(APPLICATION_DATA) => read.keep(side, &record, data),
            Some(HANDSHAKE) => {
                handshake.extend(data);
                let mut input = Reader(&handshake);
                let mut left = input;
                let mut last = None;
                while let Some((kind, _)) = message(&mut input) {
                    left = input;
                    last = Some(kind);
                }
                handshake = left.0.to_vec();
                match last {
                    Some(FINISHED) => current = epochs.next(),
                    Some(KEY_UPDATE) => {
                        current = current.and_then(|epoch| epoch.update(suite));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    read
}
