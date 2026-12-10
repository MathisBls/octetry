# TCP

Specifications: RFC 9293; RFC 9768 for the AE flag, formerly NS (`tcp.flags.ns` is an alias).

**Implemented.** Every header field, nine flags, options as raw bytes, payload length.

**Not implemented.** Option decoding, checksum verification, relative sequence numbers, stream
reassembly.

**Behavior**

- `tcp.checksum.status` is always "Unverified".
- With a data offset below 5, fixed fields are kept and the payload is not guessed.
- Reserved bits that are set are an anomaly.
- `tcp.len` is computed from the IP length, so it is right even if the payload was not captured.
