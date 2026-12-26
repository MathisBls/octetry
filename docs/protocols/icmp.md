# ICMP

Specifications: RFC 792; RFC 1191 for the MTU; IANA ICMP parameters.

**Implemented.** Type, code, checksum verification. Echo, timestamp, destination unreachable, time
exceeded, redirect, source quench and parameter problem. The original packet quoted by an error:
protocol, addresses and, for TCP and UDP, ports.

**Not implemented.** Router discovery, multi-part messages (RFC 4884), full decoding of the quoted
packet.

**Behavior**

- The quoted packet is decoded inside the ICMP layer, in fields named `icmp.orig.*`. It never changes
  the endpoints of the packet, and `ip.src` is always the sender of the message.
- A quote is cut short by design, so an incomplete one is not reported.
- `icmp.reason` is computed from the type and code, when their meaning is known.
- The checksum is verified only if the message is whole. See [TCP](tcp.md) about offload.
