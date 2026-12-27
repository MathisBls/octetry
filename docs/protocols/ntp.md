# NTP

Specification: RFC 5905 section 7.3; RFC 4330 section 3 for the era of the timestamps.

Port: UDP 123.

**Implemented.** The 48-byte header, versions 1 to 4. The reference is also shown as text at stratum
0 and 1, when it is a code such as `GPS` or `RATE`.

**Not implemented.** Extension fields and authentication codes, kept as data. Control and private
messages (modes 6 and 7): only their first byte is decoded. NTS.

**Behavior**

- A datagram whose version or mode does not exist stays UDP data.
- Timestamps do not say their era. A first bit set means 1968 to 2036, a clear one 2036 to 2104.
- A timestamp of zero means "unknown" and is shown as not available.
- Root delay and dispersion are converted to microseconds, rounded down.
