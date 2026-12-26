//! Streaming readers and writers for pcap and pcapng files, without libpcap.
//!
//! [`CaptureReader`] accepts both formats. While it reads, a [`CaptureIndex`] can
//! record where each packet is, and a [`PacketSource`] reads any of them again.
//!
//! Formats: draft-ietf-opsawg-pcap and draft-ietf-opsawg-pcapng. See
//! `docs/protocols/pcap.md` and `docs/protocols/pcapng.md` for the choices made
//! where files in the wild depart from them.
#![forbid(unsafe_code)]

mod capture;
mod common;
mod index;
mod pcap;
mod pcapng;
mod write;

pub use capture::CaptureReader;
pub use common::{BlockProblem, ByteOrder, ReadError, ReaderOptions, TimestampPrecision};
pub use index::{CaptureIndex, PacketLocation, PacketSource};
pub use pcap::{PcapHeader, PcapReader};
pub use pcapng::PcapngReader;
pub use write::{PcapWriter, PcapngWriter, WriteError};
