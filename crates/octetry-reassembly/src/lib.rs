//! Conversations, IP defragmentation and TCP stream reassembly.
//!
//! This crate knows no dissector: callers fill plain structures from whatever decoded the
//! packets. `examples/adapter` does it from an `octetry_core::Dissection`.
//!
//! 1. [`Defragmenter`] turns [`IpFragment`]s into a [`Datagram`].
//! 2. [`ConversationTable`] attributes each packet to a conversation and a [`Direction`].
//! 3. [`TcpReassembler`] orders the bytes of each direction and hands them to the caller as
//!    [`StreamEvent`]s. [`StreamRecorder`] keeps them, to follow a stream.
//!
//! Everything is bounded, and whatever a bound discards is reported. Policies are explained in
//! `docs/adr/0007-reassembly.md`.
#![forbid(unsafe_code)]

mod conversation;
mod ip;
mod pieces;
mod recorder;
mod tcp;

pub use conversation::{
    Conversation, ConversationId, ConversationLimits, ConversationTable, Direction, Endpoint,
    Observation, PacketInfo, TcpClose, TcpFlags, TcpHeader, TcpState, Traffic, Transport,
};
pub use ip::{
    Datagram, Defragmenter, DropReason, DroppedDatagram, FragmentError, FragmentLimits,
    FragmentResult, FragmentSource, FragmentStatus, IpFragment,
};
pub use pieces::{Overlap, OverlapContent};
pub use recorder::{Recorded, StreamRecorder};
pub use tcp::{
    Chunk, GapReason, StreamEvent, StreamEventKind, TcpLimits, TcpReassembler, TcpSegment,
};
