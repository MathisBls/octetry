# Architecture

## Crates

```text
octetry-cli ──→ octetry-protocols ──→ octetry-core
     └────────→ octetry-capfile ────→ octetry-core
octetry-testkit ─────────────────────→ octetry-core    (tests only)
```

`octetry-core` has no dependency. A crate is created when it has content: `filter`, `reassembly`,
`session` and `capture` will come with their milestones. `session` will hold the index, flow state
and filter results shared by the command line and the desktop application.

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
- `PacketStatus` derives from the diagnostics and from the captured length.

## Limits

`ResourceLimits` bounds layers, nesting, fields and diagnostics per packet; `ReaderOptions` bounds the
size of a record. Reaching a limit is itself a diagnostic.

## Known constraints

- A new protocol does not touch the engine. A new *family* of routes adds a variant to `Route`.
- `Next` carries one payload. A multiplexed protocol iterates within its dissector.
- A field range refers to the captured packet. Reassembled data (milestone 6) will need fields that
  refer to another buffer: this will change the API.
- Compressed DNS names are not contiguous, so `Dissection` will need a text arena (milestone 3).
- Field names follow common display filter usage (`ip.src`) for interoperability.

Decisions: [docs/adr](../adr/).
