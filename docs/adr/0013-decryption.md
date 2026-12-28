# ADR 0013: Decryption with a key log

Status: accepted

**Context.** Most traffic is HTTPS. Without its content, a user only learns which servers were
contacted. Browsers and TLS libraries can write their secrets to a file, in a common format
(`SSLKEYLOGFILE`, RFC 9850), so that their user can read their own traffic.

**Decision.** `octetry-content` decrypts a conversation from the bytes that TCP reassembly put back in
order, then separates HTTP/2 messages. It knows neither packets nor files. `octetry-analysis` joins
it to a recorded conversation, for the command line and the application.

- **A conversation, not a packet.** Each record depends on the number of those before it, and records
  do not follow the limits of packets. The packet list stays as it is on the network.
- **Each side alone.** Once both hellos are known, the two directions do not depend on each other.
- **Verified, never guessed.** Every supported cipher has a tag. What it does not confirm is not
  shown. Reading stops there, and the user is told.
- **When a key does not open a record**, the next key of the same side is tried. This covers refused
  early data and logs without the handshake secrets.
- **Keys are read when needed, and not kept.** The application remembers the path until it exits. It
  opens the file dialog itself: the page never chooses a file.

**Bounds.** The recorded conversation bounds what is decrypted. HTTP/2 headers are limited to 8 MiB
per side once decoded, and contents to 32 MiB per conversation once decompressed, because a few bytes
can stand for gigabytes.

**Dependencies.** Cryptography and decompression are not written here: `aes-gcm`, `chacha20poly1305`,
`hmac` and `sha2` from RustCrypto, `flate2`, `brotli-decompressor` and `ruzstd`. All are in Rust, without a
C compiler, under permissive licenses. BSD-3-Clause was added to the accepted ones. The tables of
HPACK are generated from the text of RFC 7541.

**Rejected.**

- `ring` or OpenSSL: they need a C compiler, and give no access to the parts of TLS needed here.
- The private key of a server: it opens nothing since TLS 1.3, nor with most of TLS 1.2.
- A local proxy with its own certificate: it changes the traffic and weakens the computer.
- CBC ciphers: rare today, and each has its own rules for padding.

**Consequences.** Filters do not see decrypted data. QUIC needs its own work: its packets are protected
one by one.

**Sources.** RFC 5246, 5288, 7541, 7905, 8446, 8448, 9110, 9113 and 9850.
