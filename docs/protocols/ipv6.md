# IPv6

Specifications: RFC 8200; RFC 2474 (DSCP), 3168 (ECN), 4302 (AH), 5095 (routing type 0), 6275 (Mobile
IPv6), 6946 (atomic fragments), 8754 (segment routing); IANA IPv6 parameters.

**Implemented.** Every header field. Extension headers: hop-by-hop options, destination options,
routing, fragment and authentication (AH). Options are split and named, their data is shown as
bytes. Addresses of routing types 0, 2 and 4 are decoded.

**Not implemented.** Defragmentation, ESP, compressed addresses of RPL (routing type 3), decoding of
the data of options, jumbogram lengths (RFC 2675).

**Behavior**

- Each extension header is a layer, so the layer limit bounds a chain of headers. They are not
  checked for order or repetition.
- `ipv6.hopopts.len_oct`, `ipv6.fraghdr.offset` and `ah.hdr_len` are in bytes.
- A later fragment is never read as TCP or UDP.
- A payload length beyond the frame is an error, but the payload is still decoded. A length of zero
  before a payload is an anomaly, except before hop-by-hop options, which may announce a jumbogram.
- An option that exceeds its header is an error, but the following header is still decoded.
- The integrity value of AH is never verified: that would take the key.
