# Progress

What has been checked, how, and what has not. Last full run: 2026-12-26, on Windows 11 only.

## Verified

| Criterion | Evidence |
|---|---|
| Formatting, Clippy with `-D warnings`, rustdoc | Clean, libraries and application |
| Tests of the libraries and the command line | All pass; the tshark comparison is ignored, since it needs tshark |
| Tests of the application | 15 in Rust, 6 for the interface, type check without warning |
| Field values, byte ranges, partial results | `octetry-protocols/tests` |
| No panic, limits, determinism on random and damaged input | property tests of the parsing crates |
| Out-of-order, repeated, conflicting and missing segments | `octetry-reassembly/tests` |
| Application driven through its real window | example, tour, filter, conversations, exchange, problem |
| Live capture, Windows 11 with Npcap | a traceroute over Ethernet, and local test traffic in the application |
| Speed and memory on a 1 GiB file | [docs/performance](docs/performance/README.md) |

## Not verified

- **Translations**: Spanish, German and Russian have not been reviewed by a native speaker.
- **Live capture on Linux and macOS**, over Wi-Fi, or without the right to capture.
- **Linux and macOS**: CI is configured but has never run.
- **The installer**: built, never installed. It is not signed, so Windows will warn about it.
- **Comparison with tshark**: written, never executed.
- **Fuzzing**: the targets type-check. No campaign has been run.
- **Minimum Rust versions**: declared from the dependencies; built only with 1.94.1.
- **License audit**: licenses were listed by hand; `cargo deny` has not run.
- **Release workflows and repository rules**: written, never executed.

## Known limits

- On macOS, quitting from the menu may skip the question about an unsaved live capture.
- `.pcap` output refuses packets dated outside 1970–2106. `.pcapng` keeps them with the nearest
  possible time and says so.
- In `octetry stream`, a long line wrapped by the terminal continues without its `│`.

## Next

[The list before a public alpha](ROADMAP.md#before-the-alpha), starting with the CI on three systems.
