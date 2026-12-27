# RTP

Specification: RFC 3550, 3551.

Port: UDP 5004.

**Implemented.** Header, contributing sources, extension.

**Not implemented.** RTCP, decoding of sound and video, padding removal, ports agreed on in SIP.

**Behavior**

- Calls choose their ports freely and nothing in RTP identifies it for sure: on another port,
  the content stays UDP data rather than a guess.
