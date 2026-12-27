# SIP

Specification: RFC 3261.

Port: UDP and TCP 5060.

**Implemented.** Request and status lines, headers, short forms of the common headers.

**Not implemented.** SIP over TLS, headers continued on several lines, description of the call
(SDP).

**Behavior**

- The body is left as data.
- Over TCP, headers that go on in the next segment are a note.
