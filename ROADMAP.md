# Roadmap

Estimates assume one full-time developer. A milestone is done when its demonstration works and is
tested, not when the code is written. Current state: [PROGRESS.md](PROGRESS.md).

| | Milestone | Estimate | Demonstration |
|---|---|---|---|
| 1 | pcap, Ethernet, IPv4, TCP, UDP, command line | done | `octetry read fixtures/sample.pcap` |
| 2 | pcapng reading, VLAN, ARP, IPv6, ICMP, IP and TCP options | 2 weeks | A pcapng file with several interfaces is read |
| 3 | DNS, DHCP, JSON output, single packet view, field selection | 2 weeks | JSON output matches tshark in CI |
| 4 | Display filters | 2 weeks | `--filter "tcp.port == 443"`, errors point at the mistake |
| 5 | Index, random access, pcap and pcapng writing | 1–2 weeks | Direct access to packet N of a multi-gigabyte file |
| 6 | Sessions, IP defragmentation, TCP streams | 3–4 weeks | An out-of-order stream is rebuilt within a memory bound |
| 7 | HTTP/1.1, TLS ClientHello, QUIC headers | 2–3 weeks | SNI read from a ClientHello spread over two segments |
| 8 | Live capture | 2 weeks | Capture verified on Windows, Linux and macOS |
| 9 | Desktop interface (Tauri 2, Svelte 5) | 4–6 weeks | A large capture is browsed with stable memory use |
| 10 | Parallelism, long fuzzing campaigns, packaging, public alpha | 3–4 weeks | Published binaries |

## The interface is the point

Milestone 9 is where octetry should differ most from existing tools. Its requirements:

- A current desktop design, not a reproduction of the classic three-pane analyzer.
- Clear hierarchy: what matters first, details on demand.
- Plain-language explanations next to protocol values.
- Light and dark themes, keyboard navigation, readable contrast.
- Millions of packets without loading them into the interface.

## Harder than it looks

- **QUIC.** Initial packets are encrypted with keys derived from the connection ID (RFC 9001).
  Reading their SNI takes AES, HKDF and CRYPTO frame reassembly. Milestone 7 stops at the headers.
- **TLS before reassembly.** ClientHellos with post-quantum key shares often exceed one TCP segment,
  which is why reassembly comes first.
- **Live capture.** Permissions differ on every system, and the Npcap license must be reviewed before
  any packaging.
- **Filtering several gigabytes** means reading the whole file: results must be progressive and
  cancellable.
