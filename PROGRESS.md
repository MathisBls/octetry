# Progress

What has been checked, how, and what has not. Last full run: 2026-12-26, on Windows 11 and in CI.

## Verified

| Criterion | Evidence |
|---|---|
| Formatting, Clippy with `-D warnings`, rustdoc | Clean, libraries and application |
| Tests of the libraries and the command line | All pass on Linux, Windows and macOS, in CI |
| Tests of the application | 15 in Rust, 6 for the interface, type check without warning |
| Comparison with tshark | Same values for 16 fields, Ethernet to TCP and UDP, on four captures |
| Fuzzing | 30 seconds per target in CI, no crash. This is a smoke test, not a campaign |
| Minimum Rust version of the libraries, licenses | CI builds with 1.88 and runs `cargo deny` |
| Field values, byte ranges, partial results | `octetry-protocols/tests` |
| No panic, limits, determinism on random and damaged input | property tests of the parsing crates |
| Out-of-order, repeated, conflicting and missing segments | `octetry-reassembly/tests` |
| Application driven through its real window | example, tour, filter, conversations, exchange, problem |
| Live capture, Windows 11 with Npcap | a traceroute over Ethernet, and local test traffic in the application |
| Speed and memory on a 1 GiB file | [docs/performance](docs/performance/README.md) |

## Not verified

- **Translations**: Spanish, German and Russian have not been reviewed by a native speaker.
- **Live capture on Linux and macOS**, over Wi-Fi, or without the right to capture.
- **The application on Linux and macOS**: CI builds and tests it, but nobody has opened its window.
- **The installer**: built, never installed. It is not signed, so Windows will warn about it.
- **Long fuzzing campaigns**.
- **Minimum Rust version of the application**: declared from its dependencies.
- **The version bump workflow**: written, never executed.

## Known limits

- On macOS, quitting from the menu may skip the question about an unsaved live capture.
- `.pcap` output refuses packets dated outside 1970–2106. `.pcapng` keeps them with the nearest
  possible time and says so.
- In `octetry stream`, a long line wrapped by the terminal continues without its `│`.

## Next

[The list before a public alpha](ROADMAP.md#before-the-alpha), starting with real use on Linux and macOS.
