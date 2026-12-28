# Progress

What has been checked, how, and what has not. Last full run: 2026-12-28, on Windows 11 and in CI.

## Verified

| Criterion | Evidence |
|---|---|
| Formatting, Clippy with `-D warnings`, rustdoc | Clean, libraries and application |
| Tests of the libraries and the command line | All pass on Linux, Windows and macOS, in CI |
| Tests of the application | 19 in Rust, 6 for the interface, type check without warning |
| Comparison with tshark | Same values for 16 fields, Ethernet to TCP and UDP, on four captures |
| Fuzzing | 30 seconds per target in CI, no crash. This is a smoke test, not a campaign |
| Minimum Rust version of the libraries, licenses | CI builds with 1.88 and runs `cargo deny` |
| Field values, byte ranges, partial results | `octetry-protocols/tests` |
| No panic, limits, determinism on random and damaged input | property tests of the parsing crates |
| Out-of-order, repeated, conflicting and missing segments | `octetry-reassembly/tests` |
| Application driven through its real window | example, tour, filter, conversations, exchange, problem |
| Title bar on Windows 11 | moved and resized (right and bottom edges) with a mouse; the buttons, a double click and an open dialog, from a script |
| Live capture, Windows 11 with Npcap | a traceroute over Ethernet, and local test traffic in the application |
| New protocols of 0.2 on real traffic, Windows 11 | NTP, STUN, SSH, FTP, MQTT, SSDP and SMB: 167 packets, none malformed |
| Program behind a connection | real sockets on Windows, Linux and macOS, in CI; a real capture in the application on Windows 11, where Discord, Steam and Chrome were named |
| Decryption of TLS | exchanges recorded with OpenSSL (TLS 1.2 and 1.3, key updates), and the traces of RFC 8448 |
| HTTPS of a real browser | Chrome 159 on Windows 11, two public sites, with the command line: HTTP/2 requests and pages read |
| Encrypted exchange in the application, Windows 11 | key file chosen in the dialog of the system, two HTTP/2 pages of a test capture read |
| Application on Ubuntu | installed from the `.deb`: example opened, packet explained, interfaces listed |
| Application on macOS, Apple silicon | installed from the `.dmg`: the window opens |
| Live capture from the application on Ubuntu | `.deb` and AppImage, in CI: packets shown, only the recording runs as root, a refusal is explained |
| Live capture on Ubuntu and macOS | pings on loopback, with the command line |
| Speed and memory on a 1 GiB file | [docs/performance](docs/performance/README.md) |

## Not verified

- **Translations**: Spanish, German and Russian have not been reviewed by a native speaker.
- **Live capture** over Wi-Fi, or on Windows and macOS without the right to capture.
- **Other protocols of 0.2 on real traffic**: IGMP, LLDP, spanning tree, WireGuard, VXLAN, GRE, SMTP, POP3,
  IMAP, SIP, RTP and SNMP were tested on packets built from their specifications only.
- **The program behind a connection in the application** on Linux and macOS.
- **Decryption in the application** on Linux and macOS, and with key files of browsers other than Chrome.
- **The password dialog of Linux**: CI authorizes the capture with a rule, nobody types a password.
- **Everyday use on Linux and macOS**, and live capture from the application on macOS.
- **The Windows installer** is not signed, so Windows will warn about it.
- **Long fuzzing campaigns**: scheduled every week, none has finished yet.
- **Minimum Rust version of the application**: declared from its dependencies.
- **The version bump workflow**: written, never executed.

## Known limits

- On macOS, quitting from the menu may skip the question about an unsaved live capture.
- `.pcap` output refuses packets dated outside 1970–2106. `.pcapng` keeps them with the nearest
  possible time and says so.
- In `octetry stream`, a long line wrapped by the terminal continues without its `│`.

## Next

[The roadmap](ROADMAP.md#next), starting with real use on Linux and macOS.
