# Changelog

This project follows [Semantic Versioning](https://semver.org). Before 1.0, a minor version may
break the API.

## Unreleased

- Streaming reader for classic pcap files, in every byte order and timestamp precision.
- Dissectors for Ethernet II, IPv4, TCP and UDP, with typed fields and exact byte ranges.
- Located diagnostics that keep partial results and tell truncated packets from malformed ones.
- `octetry read`, for files and standard input.
