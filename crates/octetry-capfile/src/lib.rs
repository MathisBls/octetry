//! Streaming reader for classic pcap files, without libpcap.
//!
//! Format: draft-ietf-opsawg-pcap. See `docs/protocols/pcap.md` for the
//! choices made where files in the wild depart from it.
#![forbid(unsafe_code)]

mod pcap;

pub use pcap::{ByteOrder, PcapHeader, PcapReader, ReadError, ReaderOptions, TimestampPrecision};
