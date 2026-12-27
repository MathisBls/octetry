# VXLAN

Specification: RFC 7348 section 5.

Port: UDP 4789.

**Implemented.** The header, then the Ethernet frame it carries.

**Not implemented.** Extensions that give a meaning to the reserved bits (group policy, VXLAN-GPE).
Port 8472, which Linux used before the standard.

**Behavior**

- A datagram without the flag of a valid network number stays UDP data.
- Reserved bytes are ignored, as the RFC requires.
