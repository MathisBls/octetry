# QUIC

Specifications: RFC 8999 (invariants), 9000 (version 1), 9369 (version 2), 9287 (fixed bit).

Port: UDP 443.

**Implemented.** Long headers: version, connection IDs, packet type, token, length. Version
Negotiation, Retry, several packets per datagram. Short headers: form, fixed bit and spin bit.

**Not implemented.** Decryption, even of Initial packets whose keys can be derived; verification of the
Retry tag; connection tracking.

**Behavior**

- Reserved bits, key phase and packet numbers are under header protection: they are not shown.
- The connection ID of a short header has no visible length, so it stays in the protected bytes.
- With an unknown version, only the invariant fields are decoded.
- The spin bit is shown as transmitted; endpoints may set it at random.
- A datagram whose first byte has neither the long header bit nor the fixed bit stays UDP data.
