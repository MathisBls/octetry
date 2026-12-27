# LLDP

Specification: IEEE 802.1AB.

EtherType: 0x88CC.

**Implemented.** The nine basic elements. Device and port identifiers are decoded as MAC addresses or
as text, management addresses as IPv4 or IPv6.

**Not implemented.** The content of the elements defined by organizations (IEEE 802.1, IEEE 802.3,
LLDP-MED), shown as bytes. Four of the capability bits have a name: switch, access point, router and
telephone.

**Behavior**

- Reading stops at the end element. What follows is Ethernet padding.
- The order of the first three elements, which the standard imposes, is not checked.
- An identifier announced as a MAC address that does not have 6 bytes is shown as text or bytes.
