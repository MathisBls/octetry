# ADR 0007: Conversations, defragmentation and TCP reassembly

Status: accepted

**Context.** Following a stream, and decoding TLS or HTTP, needs contiguous bytes. Captures lose
packets, start mid-connection and contain hostile traffic. A tool that glues bytes over a hole, or
silently picks one version of duplicated data, misleads its user.

**Decision.** `octetry-reassembly` holds three independent parts, fed with plain structures so that it
knows no dissector: `Defragmenter`, `ConversationTable`, `TcpReassembler`. The table decides which
connection a segment belongs to; the reassembler trusts it.

| Situation | Policy |
|---|---|
| Conversation table full | New conversations are refused and counted. Nothing is evicted: identifiers stay valid. |
| Ports reused | A SYN with a new number after FIN from both sides, or RST, starts a new conversation. |
| Ports reused, end not captured | A SYN that contradicts the connection opens a new conversation once the other side answers it. That SYN stays counted in the previous one. |
| SYN refused, then accepted | A SYN-ACK for the same SYN brings the connection back from reset to open. |
| No SYN: who is the client? | Guessed, and marked as such: the server is the only side below port 1024, else the only one below 49152 (RFC 6335), else the receiver of the first packet. |
| IPv4 fragments overlap | First data wins, overlap reported. |
| IPv6 fragments overlap | Datagram discarded and reported, late fragments included (RFC 8200, section 4.5). Exact duplicates are ignored, as it allows. |
| Datagram incomplete | Dropped and reported after 60 s of capture time, or when the oldest must make room. |
| TCP data received twice | First data wins. The copies are compared: identical, different or unknown. |
| Hole in a TCP stream | Later data waits. A gap is reported once a limit is reached or the stream ends. |
| Payload cut by the capture | Reported as a gap at once: nobody will send it again. |
| No SYN | Offset 0 is the first byte seen. Earlier bytes are reported and ignored. |
| RST | Reported. Later data is still accepted, since a forged RST would hide it. |

First data wins because it can be delivered at once, and never changes afterwards. Real systems
differ, so an overlap whose content differs is worth a warning whichever version is shown.

**Memory.** Data in order is lent to the caller without being stored, except for the last 64 KiB of
each direction, kept to compare retransmissions. Memory counts include an estimate of bookkeeping.
`max_memory` holds after each call; during a call it can be exceeded for a moment. The fixed state of
streams and conversations is bounded by their number instead.

**Consequences.**

- Events are pushed to a function, because data in order is borrowed from the packet.
- A packet lost by the capture blocks its direction until 1 MiB waits behind it, or until the end.
  Using the acknowledgments of the other side would be faster, but wrong when a capture reorders
  packets. It can be added later.
- Headers are taken at face value: checksums, and the numbers of FIN and RST in the table, are not
  verified. Callers may leave out segments whose checksum is wrong.
- A SYN alone does not open a conversation on ports in use: a forged one would divert the real
  traffic. If its answer was not captured, both connections stay mixed and the data of the second
  is ignored. `TcpState::conflicting_syn` is then above zero, for a warning to the user.
- `StreamRecorder::items` follows the order of delivery, where a hole delays one direction.
  `dialogue` restores the order of the exchange, by packet number.
- Conversations ignore VLANs, tunnels and interfaces: identical addresses there are mixed.
- An absurd timestamp can delay the report of timeouts, never mix datagrams.

**Cost.** AMD Ryzen 7 9800X3D, Windows 11, Rust 1.94.1, release profile, synthetic input already
decoded, one thread, 10,000 packets per run:

| Benchmark | Per packet |
|---|---|
| Conversation table, 1 / 1,000 / 10,000 conversations | 57 / 70 / 167 ns |
| TCP, 1448 bytes, in order | 91 ns (14.8 GiB/s) |
| TCP, every pair of segments swapped | 198 ns (6.8 GiB/s) |
| TCP, every segment sent twice | 399 ns (3.4 GiB/s) |
| TCP, 1,000 new streams interleaved | 749 ns (1.8 GiB/s) |
| IPv4, 4 fragments of 1480 bytes | 353 ns |

```sh
cargo bench -p octetry-reassembly --bench reassembly -- --warm-up-time 0.5 --measurement-time 2 --sample-size 50
```

**Rejected.** Storing whole streams: a large download would not fit. Evicting old conversations: the
list shown to the user would lose lines. An overlap policy per operating system: the receiver's system
is unknown.

**Sources.** RFC 791, 1122, 5961, 6335, 6946, 7323, 7413, 8200 and 9293.
