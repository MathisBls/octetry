//! Dissectors for the link, network and transport layers, and the application protocols above.
//!
//! Each module holds the static field descriptions and the dissector of one
//! protocol. Specifications and limitations are listed in `docs/protocols/`.
#![forbid(unsafe_code)]

pub mod ah;
pub mod arp;
mod checksum;
pub mod commands;
pub mod dhcp;
pub mod dns;
pub mod ethernet;
pub mod gre;
pub mod http;
pub mod icmp;
pub mod icmpv6;
pub mod igmp;
pub mod ipv4;
pub mod ipv6;
pub mod ipv6_ext;
pub mod llc;
pub mod lldp;
pub mod loopback;
pub mod mqtt;
pub mod ntp;
mod options;
pub mod quic;
mod quoted;
pub mod raw_ip;
pub mod rtp;
pub mod sip;
pub mod sll;
pub mod smb;
pub mod snmp;
pub mod ssdp;
pub mod ssh;
pub mod stp;
pub mod stun;
mod support;
pub mod tcp;
pub mod tls;
pub mod udp;
pub mod vlan;
pub mod vxlan;
pub mod wireguard;

use octetry_core::{DissectorRegistry, RegistryBuilder, RegistryError, Route};

/// Registers every dissector of this crate.
pub fn register_all(builder: &mut RegistryBuilder) -> Result<(), RegistryError> {
    builder
        .register(&ethernet::Ethernet, &[Route::LinkType(1), Route::EtherType(0x6558)])?
        .register(&raw_ip::RawIp, &[Route::LinkType(101)])?
        .register(&loopback::NULL, &[Route::LinkType(0)])?
        .register(&loopback::LOOP, &[Route::LinkType(108)])?
        .register(&sll::Sll, &[Route::LinkType(113)])?
        .register(&sll::Sll2, &[Route::LinkType(276)])?
        .register(&vlan::Vlan, &[0x8100, 0x88A8, 0x9100].map(Route::EtherType))?
        .register(&arp::Arp, &[Route::EtherType(0x0806)])?
        .register(&llc::Llc, &[Route::LengthFrame])?
        .register(&stp::Stp, &[Route::LlcService(0x42)])?
        .register(&lldp::Lldp, &[Route::EtherType(0x88CC)])?
        .register(
            &ipv4::Ipv4,
            &[Route::EtherType(0x0800), Route::LinkType(228), Route::IpProtocol(4)],
        )?
        .register(
            &ipv6::Ipv6,
            &[Route::EtherType(0x86DD), Route::LinkType(229), Route::IpProtocol(41)],
        )?
        .register(&ipv6_ext::HOP_BY_HOP, &[Route::IpProtocol(0)])?
        .register(&ipv6_ext::Routing, &[Route::IpProtocol(43)])?
        .register(&ipv6_ext::Fragment, &[Route::IpProtocol(44)])?
        .register(&gre::Gre, &[Route::IpProtocol(47)])?
        .register(&ah::Ah, &[Route::IpProtocol(51)])?
        .register(&ipv6_ext::DESTINATION, &[Route::IpProtocol(60)])?
        .register(&icmp::Icmp, &[Route::IpProtocol(1)])?
        .register(&igmp::Igmp, &[Route::IpProtocol(2)])?
        .register(&icmpv6::Icmpv6, &[Route::IpProtocol(58)])?
        .register(&tcp::Tcp, &[Route::IpProtocol(6)])?
        .register(&udp::Udp, &[Route::IpProtocol(17)])?;
    register_applications(builder)
}

fn register_applications(builder: &mut RegistryBuilder) -> Result<(), RegistryError> {
    use Route::{TcpPort, UdpPort};
    builder
        .register(&dns::Dns(dns::Transport::Udp), &[UdpPort(53)])?
        .register(&dns::Dns(dns::Transport::Multicast), &[UdpPort(5353)])?
        .register(&dns::Dns(dns::Transport::Tcp), &[TcpPort(53)])?
        .register(&dhcp::Dhcp, &[UdpPort(67), UdpPort(68)])?
        .register(&http::Http, &[TcpPort(80), TcpPort(8000), TcpPort(8080)])?
        .register(&ssh::Ssh, &[TcpPort(22)])?
        .register(&commands::ftp::DISSECTOR, &[TcpPort(21)])?
        .register(&commands::smtp::DISSECTOR, &[25, 587, 2525].map(TcpPort))?
        .register(&commands::pop::DISSECTOR, &[TcpPort(110)])?
        .register(&commands::imap::DISSECTOR, &[TcpPort(143)])?
        .register(&smb::Smb, &[TcpPort(139), TcpPort(445)])?
        .register(&mqtt::Mqtt, &[TcpPort(1883)])?
        .register(&tls::Tls, &[443, 465, 853, 990, 993, 995, 8443].map(TcpPort))?
        .register(&quic::Quic, &[UdpPort(443)])?
        .register(&ntp::Ntp, &[UdpPort(123)])?
        .register(&ssdp::Ssdp, &[UdpPort(1900)])?
        .register(&snmp::Snmp, &[UdpPort(161), UdpPort(162)])?
        .register(&stun::Stun, &[UdpPort(3478)])?
        .register(&sip::Sip { in_stream: false }, &[UdpPort(5060)])?
        .register(&sip::Sip { in_stream: true }, &[TcpPort(5060)])?
        .register(&rtp::Rtp, &[UdpPort(5004)])?
        .register(&vxlan::Vxlan, &[UdpPort(4789)])?
        .register(&wireguard::WireGuard, &[UdpPort(51820)])?;
    Ok(())
}

/// Registry holding every dissector of this crate.
pub fn default_registry() -> Result<DissectorRegistry, RegistryError> {
    let mut builder = RegistryBuilder::default();
    register_all(&mut builder)?;
    Ok(builder.build())
}
