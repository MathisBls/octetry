# DNS

Specifications: RFC 1035; 3596 (AAAA); 2782 (SRV); 2308 (SOA minimum); 6672 (DNAME); 6891 (EDNS);
9460 (SVCB, HTTPS); 7766 (TCP); 6762 (multicast DNS). Numbers: IANA DNS parameters registry.

Ports: UDP 53, TCP 53, and UDP 5353 for multicast DNS, which appears as DNS.

**Implemented.** Header and flags, the four sections, and the data of A, AAAA, CNAME, DNAME, NS, PTR,
MX, TXT, SOA, SRV, SVCB, HTTPS and OPT. Other data is kept as bytes.

**Not implemented.** DNSSEC records, CAA, NAPTR, content of EDNS options, reassembly over TCP,
encrypted transports.

**Names**

- A decompressed name is not contiguous in the packet. It is copied into the `Dissection`, at most
  256 KiB per packet, and the field range covers the bytes found in place, pointer included.
- A pointer must designate bytes after the header and before the name (or part of name) that holds
  it. At most 32 are followed. A name is limited to 255 bytes on the wire.
- Dots and backslashes inside a label are escaped with a backslash, bytes that are not printable
  ASCII become `\DDD`, in decimal. The root is `.`. UTF-8 names of multicast DNS are escaped too.
- TXT and ALPN values are the raw packet bytes: whoever displays them must escape them. The summary
  does.

**Behavior**

- A malformed name or record stops the layer: what follows cannot be trusted.
- An address with a wrong length is an error, and is kept as bytes.
- Over TCP, several messages per segment are decoded. A message that continues in the next segment
  is a note.
- A TCP segment is recognized by its first 14 bytes: known opcode, clear reserved bit, no response
  code in a query, at most one question, and a length prefix that can hold the announced records.
- When the length prefix was sent alone in the previous segment (RFC 7766, section 8), a segment that
  is exactly one message is decoded without prefix. Other segments, the lone prefix included, stay
  TCP data.
- With an OPT record, `dns.rcode.extended` is the whole response code (RFC 6891, 6.1.3) and the
  summary uses it. `dns.flags.rcode` is always the four bits of the header.
- The summary of a response with the TC flag says "(truncated)", never "(no answer)".
- In multicast DNS the top bit of the class is a field of its own.
