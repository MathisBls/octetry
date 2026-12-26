# VLAN tags

Specification: IEEE 802.1Q, including the service tags formerly in 802.1ad.

**Implemented.** Priority, drop eligible indicator, VLAN ID, EtherType or length of the payload.
EtherTypes 0x8100, 0x88a8 and 0x9100 (older double tagging).

**Not implemented.** MAC-in-MAC (802.1ah).

**Behavior**

- Each tag is a layer, so the layer limit bounds a stack of tags.
- VLAN ID 4095 is reserved and reported as an anomaly.
- Most network cards remove the tag before the capture: its absence proves nothing.
