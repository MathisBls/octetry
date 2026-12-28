//! What a conversation says once its layers are removed: TLS, with the keys that a program wrote
//! to a key log file, then HTTP/2.
//!
//! Nothing is broken here: without the keys, the data stays encrypted. Each direction is read on
//! its own, from the bytes that TCP reassembly put back in order. Whatever cannot be read is
//! reported, and never guessed. Choices are explained in `docs/adr/0013-decryption.md`.
#![forbid(unsafe_code)]

mod bytes;
mod compression;
mod hpack;
mod http2;
mod keylog;
mod tls;

pub use bytes::{Piece, Side};
pub use compression::decompress;
pub use http2::{Header, Http2, Message, is_http2, is_http2_server, read_http2};
pub use keylog::KeyLog;
pub use tls::{Decrypted, Obstacle, decrypt, is_tls};
