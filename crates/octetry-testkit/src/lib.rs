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

mod applications;
mod build;
mod demo;
mod devices;
mod fixtures;
mod invariants;
mod local;
mod network;
mod servers;
mod tunnels;

pub use applications::{
    application_frames, client_hello, dhcp, dns_message, dns_name, dns_record, server_hello,
    tls_record,
};
pub use build::{Ipv4Builder, Pcap, Pcapng, ethernet, tcp, udp};
pub use devices::{
    ber, device_frames, llc, mqtt, rtp, sip_invite, smb, smb_length, snmp, snmp_item, stp, stun,
};
pub use fixtures::{fixtures, https_keys};
pub use invariants::{check, packet};
pub use local::{igmp, lldp, lldp_element, local_frames, ntp, ssdp};
pub use network::{arp, icmp, ipv6, ipv6_with_checksum, ndp_prefix, sll, sll2, tcp_options, vlan};
pub use servers::{server_frames, ssh_negotiation, ssh_packet};
pub use tunnels::{gre, tunnel_frames, vxlan, wireguard};
