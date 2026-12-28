# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, a minor version may
break the API.

## Unreleased

## 0.3.0 - 2026-12-28

### Added

- Your own HTTPS traffic can be read. Give octetry the key file that your browser writes, in
  "Exchange" or with `octetry stream --keys`: TLS 1.2 and 1.3 are decrypted.
  [How to do it](docs/decryption.md).
- HTTP/2: requests and answers are shown one by one, with their headers, and their content is
  decompressed.
- An encrypted exchange says why it cannot be read, and what to do.

## 0.2.0 - 2026-12-27

### Added

- New protocols, explained like the others: NTP (time), IGMP (multicast groups), LLDP (neighbors of a
  switch) and SSDP (televisions, routers and speakers).
- Tunnels: WireGuard, VXLAN and GRE. The packets inside the last two are decoded too.
- Servers: FTP, SMTP, POP3, IMAP, and SSH until its encryption starts. octetry says when a password
  travels in clear text.
- Calls and games: STUN, on any port, SIP and RTP.
- Shared files, connected objects and network equipment: SMB 2 and 3 headers, MQTT, SNMP versions 1
  and 2c, and spanning tree messages between switches.
- During a live capture, the application shows which program is behind each conversation. It says
  "unknown" when the system does not tell, and never guesses.

## 0.1.4 - 2026-12-27

### Added

- When a newer version exists, octetry offers to install it and restart. Nothing is installed
  without a click, and only files signed by the project are accepted.
- The welcome screen shows the version. Next to it, a box turns off the look for new versions, which
  asks GitHub at startup and sends nothing about you or your captures.

## 0.1.3 - 2026-12-27

### Changed

- Linux: the application no longer needs `sudo` or `setcap` to capture. The desktop asks for the
  password when a capture starts, and only the recording runs with administrator rights.

## 0.1.2 - 2026-12-27

### Changed

- Windows: octetry draws its own title bar, which follows the theme and the language. Hovering over
  its maximize button does not offer the snap layouts of Windows 11: use Win+Z or Win+arrows. Linux
  and macOS keep the title bar of the system.

## 0.1.1 - 2026-12-27

### Fixed

- macOS: the application bundle had an incomplete signature, which could make macOS call it damaged.
  It is still not signed by a known developer, so a warning remains.
- Capture dialog: Enter starts the capture instead of closing the dialog.
- French explanations address the reader as "tu", like the interface.

### Added

- The names of 41 more ports, such as Git, WHOIS, IRC, Docker, Modbus, GTP and BACnet.

## 0.1.0 - 2026-12-26

First release. It has been used on Windows 11 only: the Linux and macOS builds have passed automatic
tests and nothing more. The installers are not signed.

### Desktop application

- Packet list with one plain sentence per packet, timeline, conversations, exchanges put back in
  order, and an explanation of every field and problem.
- Display filters with suggestions, export of all packets or of the filtered ones.
- Live capture, with incoming and outgoing packets told apart. The card that leads to the internet
  comes first. Verified on Windows only.
- English, French, Spanish, German and Russian, for the interface and every explanation. Technical
  field names stay in English. Light and dark themes, and a guided tour of the sample.

### Command line

- `octetry read`, for pcap and pcapng files and standard input, with `--filter` and JSON output.
- `show`, `conversations`, `stream`, `interfaces` and `capture`.
- `stream` marks each line of content with `│`, and shows content with control characters in
  hexadecimal, so that a captured message cannot imitate the output or drive the terminal.
- Saving to pcapng warns when a packet has a time that the format cannot hold.

### Libraries

- Streaming readers for pcap and pcapng, random access, and writers.
- Dissectors for Ethernet, VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP/1.x, TLS
  handshakes and QUIC headers, with typed fields and exact byte ranges.
- Located diagnostics that keep partial results and tell truncated packets from malformed ones.
- Checksum verification that recognizes values left to the network card.
- IP defragmentation, conversations and TCP reassembly within a memory bound.
