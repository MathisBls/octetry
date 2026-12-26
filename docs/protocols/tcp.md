# TCP

Specifications: RFC 9293; RFC 9768 for the AE flag, formerly NS (`tcp.flags.ns` is an alias);
RFC 2018 (SACK), RFC 7323 (window scale, timestamps); IANA TCP option kinds.

**Implemented.** Every header field, nine flags, payload length, checksum verification over
IPv4 and IPv6. Options: maximum segment size, window scale, SACK permitted, SACK blocks, timestamps;
others are named and shown as bytes.

**Not implemented.** Scaled window, relative sequence numbers, stream
reassembly.

**Behavior**

- **Checksums left to the network card are "Offloaded", not wrong.** On the capturing machine, packets
  are often seen before the card fills the checksum in. It then holds zero, or the sum of the pseudo
  header, with or without the length. These three values are recognized and raise no problem. A damaged
  packet has one of them by chance about 3 times in 65,536.
- Any other wrong checksum is a warning, not an error: the segment can still be read.
- The checksum is "Unverified" if a part of the segment is missing (cut by the capture, or in another
  IP fragment), if the IP length is wrong or zero, or if a source route, a routing header or a home
  address hides the final addresses.
- An option with a wrong length is an error, but the payload is still decoded.
- With a data offset below 5, fixed fields are kept and the payload is not guessed.
- Reserved bits that are set are an anomaly.
- `tcp.len` is computed from the IP length, so it is right even if the payload was not captured.
