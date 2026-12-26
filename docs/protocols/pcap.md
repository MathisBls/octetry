# Classic pcap files

Specification: [draft-ietf-opsawg-pcap-07](https://datatracker.ietf.org/doc/draft-ietf-opsawg-pcap/07/),
an Internet-Draft.

**Implemented.** Version 2.4, both byte orders, microseconds and nanoseconds, link type, snapshot
length, FCS length.

**Writing.** Little-endian, nanoseconds. A packet of another link type, longer than the announced
snapshot length (256 KiB by default), or dated outside 1970–2106 is refused.

**Not implemented.** Versions before 2.4, variants with
other magic numbers, compressed files.

**Choices**

- Records above a configurable limit (256 KiB by default) are refused before any allocation.
- The announced snapshot length is not enforced: a larger record is read if it is within the limit.
- A captured length above the original length is accepted and reported as an anomaly.
- An out-of-range timestamp fraction is carried over to the seconds.
- Reserved bits set next to the link type are an error, as the draft recommends.
- Any damage is fatal, since the format has no marker to resynchronize on. Packets already read stay
  valid. If the file ends inside a packet, its bytes are delivered before the error.
- The FCS length is exposed but the FCS is not removed from packets.
