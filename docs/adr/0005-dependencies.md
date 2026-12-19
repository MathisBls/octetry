# ADR 0005: Dependencies

Status: accepted

| Use | Crate | License |
|---|---|---|
| Command line | `clap`, `anstream`, `anstyle` | MIT OR Apache-2.0 |
| Typed errors | `thiserror` | MIT OR Apache-2.0 |
| Tests only | `proptest`, `criterion`, `serde_json` | MIT OR Apache-2.0 |
| Fuzzing only | `libfuzzer-sys` | see its crate |

`octetry-core` and `octetry-protocols` depend on nothing external.

**Rejected.** `etherparse`, `pcap-parser` and `pcap-file` are good crates, but they would provide the
heart of the project without field ranges or partial diagnostics. `zerocopy` adds nothing to
`from_be_bytes` here.

**Minimum Rust version: 1.88**, required by `proptest` 1.12.
