# STUN

Specification: RFC 8489, 8656 (TURN), 8445 (ICE).

Port: UDP 3478, and any UDP port when the message is recognized.

**Implemented.** Header, addresses in clear and hidden form, errors, texts.

**Not implemented.** Verification of the signature and of the fingerprint, STUN over TCP, TURN
channel data.

**Behavior**

- Recognized on any port by its fixed value, its first two bits and an exact length.
- An attribute that octetry does not decode is shown as bytes.
- Tested with a message published in RFC 5769.
