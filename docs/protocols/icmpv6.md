# ICMPv6

Specifications: RFC 4443; RFC 4861 (neighbor discovery), 8106 (DNS servers), 3810 (names of listener
messages); IANA ICMPv6 parameters.

**Implemented.** Type, code, checksum verification. Echo, destination unreachable, packet too big, time
exceeded and parameter problem, with the original packet. Router and neighbor solicitations and
advertisements, redirect. Options: link addresses, prefix, redirected header, MTU, DNS servers.

**Not implemented.** Contents of multicast listener messages, router preference, other options (shown
as bytes), extension headers inside a quoted packet.

**Behavior**

- The quoted packet is decoded inside the ICMPv6 layer, in fields named `icmpv6.orig.*`. It never
  changes the endpoints of the packet.
- An option of length zero is an error that ends the layer, as RFC 4861 requires.
- A link address option that does not hold a MAC address is shown as bytes.
- The checksum covers the IPv6 addresses. It is verified only if the message is whole.
