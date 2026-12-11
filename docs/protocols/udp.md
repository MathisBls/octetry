# UDP

Specification: RFC 768.

**Implemented.** Every header field, payload delimited by the UDP length.

**Not implemented.** Checksum verification, UDP options, jumbograms.

**Behavior**

- A checksum of zero is "Not present"; any other value is "Unverified".
- A length below 8 stops the layer. A length beyond the packet is an error, but the payload is kept.
- In a first fragment, the length covers the whole datagram, so exceeding the fragment is normal.
