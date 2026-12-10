# IPv4

Specifications: RFC 791, RFC 1071 (checksum), RFC 2474 (DSCP), RFC 3168 (ECN).

**Implemented.** Every header field, header checksum verification, options as raw bytes, dispatch by
protocol number.

**Not implemented.** Option decoding, defragmentation.

**Behavior**

- `ip.hdr_len` and `ip.frag_offset` are in bytes.
- The checksum is verified only if the whole header was captured. A mismatch is a warning, because
  hardware offload causes it on outgoing packets.
- Later fragments are never read as TCP or UDP. The first one is, knowing that the rest is elsewhere.
- With an IHL below 5, fixed fields are kept and the payload is not guessed.
- A total length beyond the frame is an error, but the payload is still decoded.
- A total length of zero is an anomaly, seen with segmentation offload: the frame length is used.
