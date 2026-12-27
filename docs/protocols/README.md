# Protocols

| Protocol | Specification | Tests |
|---|---|---|
| [pcap](pcap.md) | draft-ietf-opsawg-pcap-07 | `octetry-capfile/tests/pcap.rs` |
| [pcapng](pcapng.md) | draft-ietf-opsawg-pcapng | `octetry-capfile/tests/pcapng.rs` |
| [Ethernet](ethernet.md) | IEEE 802.3, IANA EtherType registry | `octetry-protocols/tests/` |
| [Link types](link-types.md) | LINKTYPE registry | `octetry-protocols/tests/network.rs` |
| [VLAN](vlan.md) | IEEE 802.1Q | `octetry-protocols/tests/network.rs` |
| [ARP](arp.md) | RFC 826, 5227 | `octetry-protocols/tests/network.rs` |
| [IPv4](ipv4.md) | RFC 791, 1071, 1108, 2113, 2474, 3168 | `octetry-protocols/tests/` |
| [IPv6](ipv6.md) | RFC 8200, 4302, 5095, 6946, 8754 | `octetry-protocols/tests/network.rs` |
| [ICMP](icmp.md) | RFC 792, 1191 | `octetry-protocols/tests/network.rs` |
| [ICMPv6](icmpv6.md) | RFC 4443, 4861, 8106 | `octetry-protocols/tests/network.rs` |
| [TCP](tcp.md) | RFC 9293, 9768, 2018, 7323 | `octetry-protocols/tests/` |
| [UDP](udp.md) | RFC 768, 6935, 8200 | `octetry-protocols/tests/` |
| [DNS](dns.md) | RFC 1035, 3596, 6762, 6891, 9460 | `octetry-protocols/tests/applications*.rs` |
| [DHCP](dhcp.md) | RFC 2131, 2132 | `octetry-protocols/tests/applications*.rs` |
| [HTTP/1.x](http.md) | RFC 9110, 9112 | `octetry-protocols/tests/applications*.rs` |
| [TLS](tls.md) | RFC 5246, 8446 | `octetry-protocols/tests/applications*.rs` |
| [QUIC](quic.md) | RFC 8999, 9000, 9369 | `octetry-protocols/tests/applications*.rs` |
| [NTP](ntp.md) | RFC 5905 | `octetry-protocols/tests/local.rs` |
| [IGMP](igmp.md) | RFC 1112, 2236, 3376 | `octetry-protocols/tests/local.rs` |
| [LLDP](lldp.md) | IEEE 802.1AB | `octetry-protocols/tests/local.rs` |
| [SSDP](ssdp.md) | UPnP Device Architecture 2.0 | `octetry-protocols/tests/local.rs` |
| [WireGuard](wireguard.md) | wireguard.com/protocol | `octetry-protocols/tests/tunnels.rs` |
| [VXLAN](vxlan.md) | RFC 7348 | `octetry-protocols/tests/tunnels.rs` |
| [GRE](gre.md) | RFC 2784, 2890, 2637 | `octetry-protocols/tests/tunnels.rs` |
| [FTP, SMTP, POP3, IMAP](commands.md) | RFC 959, 5321, 1939, 9051 | `octetry-protocols/tests/servers.rs` |
| [SSH](ssh.md) | RFC 4253 | `octetry-protocols/tests/servers.rs` |
| [STUN](stun.md) | RFC 8489, 8656 (TURN), 8445 (ICE) | `octetry-protocols/tests/devices.rs` |
| [RTP](rtp.md) | RFC 3550, 3551 | `octetry-protocols/tests/devices.rs` |
| [SIP](sip.md) | RFC 3261 | `octetry-protocols/tests/devices.rs` |
| [SMB](smb.md) | MS-SMB2 | `octetry-protocols/tests/devices.rs` |
| [MQTT](mqtt.md) | MQTT 3.1.1 and 5.0 (OASIS) | `octetry-protocols/tests/devices.rs` |
| [SNMP](snmp.md) | RFC 1157, 3416, 3412; encoding of ITU-T X.690 | `octetry-protocols/tests/devices.rs` |
| [LLC](llc.md) | IEEE 802.2, RFC 1042 (SNAP) | `octetry-protocols/tests/devices.rs` |
| [Spanning tree](stp.md) | IEEE 802.1D | `octetry-protocols/tests/devices.rs` |
