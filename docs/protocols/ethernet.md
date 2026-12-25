# Ethernet

Specification: IEEE 802.3; values from the IANA EtherType registry.

**Implemented.** Destination, source, EtherType, 802.3 length. Dispatch by EtherType.

**Not implemented.** LLC and SNAP, frame check sequence, padding display.

**Behavior**

- From 0x0600 the field is an EtherType; up to 1500 it is a length. Values in between are malformed.
- An 802.3 payload is delimited by its length and left undecoded.
- Padding is excluded by the length of the IP packet.
- [VLAN tags](vlan.md) are separate layers.
