# GRE

Specifications: RFC 2784 and 2890; RFC 2637 section 4.1 for version 1, used by PPTP.

IP protocol: 47.

**Implemented.** Flags, checksum, key, sequence number, and the acknowledgment of version 1. The packet
carried is decoded if it is IPv4, IPv6, an Ethernet frame or another supported EtherType.

**Not implemented.** Source routing of RFC 1701: what follows it stays data. PPP.

**Behavior**

- A version above 1 is an error.
- A key identifies a tunnel. It protects nothing.
