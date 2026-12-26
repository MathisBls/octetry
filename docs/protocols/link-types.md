# Link types

Specifications: the LINKTYPE registry of tcpdump.org, with its LINUX_SLL and LINUX_SLL2 pages.

| Link type | Contents | Layer |
|---|---|---|
| 1 | Ethernet | [`eth`](ethernet.md) |
| 101 | IPv4 or IPv6, according to the version | `raw`, without bytes of its own |
| 228, 229 | IPv4, IPv6 | none |
| 0 | BSD loopback, family in the byte order of the capturing machine | `null` |
| 108 | OpenBSD loopback, family in network byte order | `null` |
| 113, 276 | Linux cooked capture, versions 1 and 2 ("any" interface) | `sll` |

**Not implemented.** Payloads other than an EtherType in cooked captures (802.2, CAN, Netlink).

**Behavior**

- The byte order of link type 0 is guessed: address families are small numbers, so the wrong order
  gives a huge one.
- 24, 28 and 30 all mean IPv6, depending on the BSD system that made the capture.
- A cooked capture keeps the source link address only. Without an IP layer, as for ARP, the packet
  has no endpoints.
