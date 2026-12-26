# Roadmap

What exists, what is left before a public alpha, and what could follow. Evidence for each claim is in
[PROGRESS.md](PROGRESS.md).

| | Milestone | State |
|---|---|---|
| 1 | pcap, Ethernet, IPv4, TCP, UDP, command line | done |
| 2 | pcapng, VLAN, ARP, IPv6, ICMP, IP and TCP options | done |
| 3 | DNS, DHCP, JSON output, single packet view, field selection | done; comparison with tshark never run |
| 4 | Display filters | done |
| 5 | Index, random access, pcap and pcapng writing | done |
| 6 | Conversations, IP defragmentation, TCP streams | done |
| 7 | HTTP/1.x, TLS handshakes, QUIC headers | done |
| 8 | Live capture | done on Windows; Linux and macOS untested |
| 9 | Desktop application | done on Windows; Linux and macOS untested |
| 10 | Published alpha | not started |

## Before the alpha

- Real live captures on Linux and macOS.
- CI running on the three systems, with the tshark comparison.
- Long fuzzing campaigns.
- Signed installers.

## Ideas, not promises

- The program behind each connection, and the owner or country of an address.
- Traceroute from the application.
- Parallel reading of large files.
- HTTP/2, QUIC Initial decryption, decryption with a key log file.

## Harder than it looks

- **QUIC.** Initial packets are encrypted with keys derived from the connection ID (RFC 9001).
  Reading their SNI takes AES, HKDF and CRYPTO frame reassembly. octetry stops at the headers.
- **Live capture.** Permissions differ on every system, and the Npcap license forbids shipping it.
- **Filtering several gigabytes** means reading the whole file: results must be progressive and
  cancellable.
