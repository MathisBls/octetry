# Architecture

## Crates

```mermaid
flowchart TD
    app["Desktop application"] --> analysis
    app --> filter
    app --> explain
    app --> capture
    cli["octetry-cli"] --> analysis
    cli --> filter
    cli --> explain
    cli --> capture
    analysis["octetry-analysis: ties the parts together"] --> protocols
    analysis --> reassembly
    analysis --> capfile
    protocols["octetry-protocols: dissectors"] --> core
    analysis --> content["octetry-content: decryption and HTTP/2"]
    reassembly["octetry-reassembly: conversations and streams"] --> core
    filter["octetry-filter: display filters"] --> core
    capfile["octetry-capfile: pcap and pcapng"] --> core
    explain["octetry-explain: plain-language texts"] --> core
    capture["octetry-capture: live capture"]
    core["octetry-core: engine and contracts"]
```

`octetry-core` has no dependency. `octetry-testkit` builds packets for the tests. Only
`octetry-capture` contains `unsafe` code.

## Desktop application

`apps/desktop` ([ADR 0009](../adr/0009-desktop-application.md)):

| Folder | Holds |
|---|---|
| `src/backend` | Calls to Rust, their types, and a fake version for work in a browser |
| `src/state` | What is open, selected and filtered |
| `src/features` | One folder per part of the screen |
| `src/components`, `src/text` | Shared pieces; translations and formats |
| `src-tauri/src/session` | One open capture: loading, index, filter, conversations, live, saving |
| `src-tauri/src/present.rs` | From packets to what is displayed |

## From bytes to fields

1. `PcapReader::next_packet` lends a `CapturedPacket<'_>` that borrows its internal buffer.
2. `Engine::dissect` starts from the link type and loops: each `Dissector` decodes one layer and
   returns `Next`, which names the route to the following one. There is no recursion.
3. The result goes into a `Dissection`, whose allocations are reused from packet to packet.
4. A `DissectionView` pairs the result with the bytes, and resolves fields on access.

## Ownership and lifetimes

| Data | Type | Owner | Lives |
|---|---|---|---|
| Packet buffer | `Vec<u8>` | reader | until the next packet |
| Borrowed packet | `CapturedPacket<'a>` | nobody | `'a`, the buffer |
| Result | `Dissection` | caller | as long as wanted, no lifetime |
| Result being read | `DissectionView<'a>` | nobody | ties result and bytes |
| Metadata | `PacketMetadata` | whoever copies it | no lifetime |

`PcapReader` is not an `Iterator`, because that trait cannot lend a reused buffer.

## Errors

- `Engine::dissect` returns no `Result`. Problems are located `Diagnostic`s next to the fields.
- A dissector stops with `Stop`, which only the diagnostic functions can create.
- `Input` tracks two bounds: bytes captured, and bytes announced. Reading past the first is
  `CaptureTruncated`, a note. Reading past the second is `UnexpectedEnd`, an error. In a first IP
  fragment it is `ContinuesInFragment`, a note.
- `Input` also carries the IP addresses that transport checksums cover (`with_pseudo_header`). The IP
  layers attach them only if the length of the datagram is reliable, and `whole_datagram` returns them
  only if no byte is missing. Without them a checksum stays "Unverified".
- `PacketStatus` derives from the diagnostics and from the captured length.

## Limits

`ResourceLimits` bounds layers, nesting, fields and diagnostics per packet; `ReaderOptions` bounds the
size of a record. Reaching a limit is itself a diagnostic.

## Known constraints

- A new protocol does not touch the engine. A new *family* of routes adds a variant to `Route`.
- `Next` carries one payload. A multiplexed protocol iterates within its dissector.
- A field range refers to the captured packet. Rebuilt TCP streams are shown as data: they are not
  dissected again.
- Compressed DNS names are not contiguous. `add_text` copies them into the `Dissection`, within a
  fixed budget per packet.
- A port does not prove a protocol: a dissector may refuse a payload (`Dissector::accepts`).
- Field names follow common display filter usage (`ip.src`) for interoperability.

Decisions: [docs/adr](../adr/).
