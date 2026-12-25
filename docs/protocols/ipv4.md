# IPv4

Specifications: RFC 791, RFC 1071 (checksum), RFC 2474 (DSCP), RFC 3168 (ECN),
RFC 1108 (security options), RFC 2113 (router alert), IANA IP option numbers.

**Implemented.** Every header field, header checksum verification, dispatch by protocol number.
Options: record route, source routes, timestamp and router alert; others are named and shown as bytes.

**Not implemented.** Decoding of security options.

**Behavior**

- `ip.hdr_len` and `ip.frag_offset` are in bytes.
- The checksum is verified only if the whole header was captured. A mismatch is a warning. A checksum
  of zero is "Offloaded", not wrong: the network card fills it in after the point of capture.
- Later fragments are never read as TCP or UDP. The first one is, knowing that the rest is elsewhere.
- An option with a wrong length is an error and ends the list, but the payload is still decoded.
- With an IHL below 5, fixed fields are kept and the payload is not guessed.
- A total length beyond the frame is an error, but the payload is still decoded.
- A total length of zero is an anomaly, seen with segmentation offload: the frame length is used.
