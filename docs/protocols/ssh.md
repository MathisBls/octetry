# SSH

Specification: RFC 4253.

Port: TCP 22.

**Implemented.** The identification line, the packets sent before encryption, and the lists of
algorithms of the negotiation.

**Not implemented.** The content of the key exchange, decryption.

**Behavior**

- After "New keys", the rest of the segment is marked as encrypted.
- Later segments hold nothing that identifies SSH: they stay TCP data.
- A negotiation that continues in the next segment is a note.
