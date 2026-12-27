# IGMP

Specifications: RFC 1112, 2236 and 3376.

**Implemented.** Queries, reports of the three versions, group records with their sources, leave
messages, and the checksum.

**Not implemented.** Other types (DVMRP, PIM version 1): the rest stays data.

**Behavior**

- A query of 12 bytes or more is a version 3 query. Its times above 127 are floating-point numbers,
  shown as their value.
- Bytes after a message are allowed. They are covered by the checksum and kept as data.
