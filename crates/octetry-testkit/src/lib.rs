//! Packet builders, reproducible fixtures and invariant checks. Never published.
//!
//! The encoders are written independently from the dissectors, so that a shared
//! mistake cannot hide in both.
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a wrong fixture must fail loudly"
)]

mod build;
mod fixtures;
mod invariants;

pub use build::{Ipv4Builder, Pcap, ethernet, tcp, udp};
pub use fixtures::fixtures;
pub use invariants::{check, packet};
