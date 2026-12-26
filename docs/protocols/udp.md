# UDP

Specifications: RFC 768; RFC 8200 and 6935 for the checksum over IPv6.

**Implemented.** Every header field, payload delimited by the UDP length, checksum
verification over IPv4 and IPv6.

**Not implemented.** UDP options, jumbograms.

**Behavior**

- A checksum of zero is "Not present". Over IPv6 this is also an anomaly, because only tunnels may
  omit it.
- A checksum left to the network card is "Offloaded"; any other wrong one is a warning.
  See [TCP](tcp.md), also for the cases left "Unverified".
- A length below 8 stops the layer. A length beyond the packet is an error, but the payload is kept.
- In a first fragment, the length covers the whole datagram, so exceeding the fragment is normal.
