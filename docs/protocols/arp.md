# ARP

Specifications: RFC 826; RFC 5227 for probes and announcements; IANA ARP parameters.

**Implemented.** Every field. Addresses are decoded when they are MAC (6 bytes) and IPv4 addresses;
other sizes are shown as bytes.

**Not implemented.** RARP frames (EtherType 0x8035). Detection of conflicting answers.

**Behavior**

- The endpoints of the packet stay the MAC addresses of the frame.
- A request or reply whose sender and target are the same address is an announcement. A request sent
  from 0.0.0.0 is a probe.
- Ethernet padding is not part of the layer.
