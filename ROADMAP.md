# Roadmap

What exists, what is left before a stable version, and what could follow. Evidence for each claim is in
[PROGRESS.md](PROGRESS.md).

| | Milestone | State |
|---|---|---|
| 1 | pcap, Ethernet, IPv4, TCP, UDP, command line | done |
| 2 | pcapng, VLAN, ARP, IPv6, ICMP, IP and TCP options | done |
| 3 | DNS, DHCP, JSON output, single packet view, field selection | done |
| 4 | Display filters | done |
| 5 | Index, random access, pcap and pcapng writing | done |
| 6 | Conversations, IP defragmentation, TCP streams | done |
| 7 | HTTP/1.x, TLS handshakes, QUIC headers | done |
| 8 | Live capture | done |
| 9 | Desktop application | done; little used on Linux and macOS |
| 10 | Published alpha | done: 0.1.0 |
| 11 | Local network, servers, calls, tunnels; program behind each connection | done |
| 12 | Decryption with a key log file, HTTP/2 | done |

## Next

- Real use on Linux and macOS, live capture included.
- Results of the weekly fuzzing campaigns.
- Signed installers.

## Ideas, not promises

- The owner or country of an address.
- Traceroute from the application.
- Parallel reading of large files.
- QUIC decryption and HTTP/3.
- Decrypted data in the packet list and the filters.

## Harder than it looks

- **QUIC.** Initial packets are encrypted with keys derived from the connection ID (RFC 9001).
  Reading their SNI takes AES, HKDF and CRYPTO frame reassembly. octetry stops at the headers.
- **Live capture.** Permissions differ on every system, and the Npcap license forbids shipping it.
- **Filtering several gigabytes** means reading the whole file: results must be progressive and
  cancellable.
