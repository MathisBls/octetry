# Progress

## Milestone 1: complete, verified on Windows only

| Criterion | Evidence |
|---|---|
| Formatting, Clippy with `-D warnings`, rustdoc | Clean |
| Tests | 43 pass, 1 ignored (needs tshark) |
| pcap variants, damaged files | `octetry-capfile/tests/pcap.rs` |
| Field values and byte ranges, partial results, fragments | `octetry-protocols/tests/dissect.rs` |
| No panic, ranges in bounds, limits, determinism | `octetry-protocols/tests/properties.rs`, also run once with 200,000 cases per property |
| Command line output, exit codes, streaming | `octetry-cli/tests/cli.rs` |
| Memory on a 1 GiB file | [5.3 MiB peak](docs/performance/README.md) |

## Not verified

- **Linux and macOS**: CI is configured but has never run.
- **Comparison with tshark**: written, never executed (tshark is not installed on the development
  machine).
- **Fuzzing**: the five targets type-check. No fuzzing has been performed.
- **MSRV 1.88**: declared from the requirements of the dependencies; built only with 1.94.1.
- **License audit**: licenses were listed by hand; `cargo deny` has not run.
- **Release workflows and repository rulesets**: written, never executed.

## Next

Milestone 2, starting with pcapng.
