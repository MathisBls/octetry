# ADR 0005: Dependencies

Status: accepted

| Use | Crate | License |
|---|---|---|
| Command line | `clap`, `anstream`, `anstyle` | MIT OR Apache-2.0 |
| Typed errors | `thiserror` | MIT OR Apache-2.0 |
| Tests only | `proptest`, `criterion`, `serde_json` | MIT OR Apache-2.0 |
| Live capture | `libloading`, see [ADR 0008](0008-live-capture.md) | ISC |
| Decryption and decompression | `aes-gcm`, `chacha20poly1305`, `hmac`, `sha2`, `flate2`, `brotli-decompressor`, `ruzstd`, see [ADR 0013](0013-decryption.md) | MIT, Apache-2.0, BSD-3-Clause |
| Desktop application | `tauri`, `tauri-plugin-dialog`, Svelte, see [ADR 0009](0009-desktop-application.md) | MIT OR Apache-2.0, MIT |
| Fuzzing only | `libfuzzer-sys` | see its crate |

`octetry-core` and `octetry-protocols` depend on nothing external.

**Rejected.** `etherparse`, `pcap-parser` and `pcap-file` are good crates, but they would provide the
heart of the project without field ranges or partial diagnostics. `zerocopy` adds nothing to
`from_be_bytes` here.

**Minimum Rust version: 1.88**, required by `proptest` 1.12. The desktop application needs 1.89, for
`File::try_lock`.
