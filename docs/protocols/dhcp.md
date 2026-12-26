# DHCP

Specifications: RFC 2131, 2132; RFC 951 for BOOTP. Option names: IANA BOOTP/DHCP parameters registry.

Ports: UDP 67 and 68.

**Implemented.** Every fixed field, magic cookie, and options 1, 3, 6, 12, 15, 50, 51, 53, 54, 55, 58
and 59. Other options are named when common, and kept as bytes.

**Not implemented.** Option overload (52), options split in several parts (RFC 3396), relay agent
sub-options, DHCPv6.

**Behavior**

- An option with a wrong length is an error, is kept as bytes, and the next one is decoded.
- Without the magic cookie, the message is plain BOOTP: the rest is left undecoded.
- A missing end option is an anomaly.
- The hardware address is a MAC address only for type 1 and length 6.
