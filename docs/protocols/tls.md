# TLS

Specifications: RFC 8446, 5246; 6066 (server name); 7301 (ALPN); 8701 (GREASE). Numbers: IANA TLS
registries.

Ports: TCP 443, 465, 853, 990, 993, 995 and 8443.

**Implemented.** Records, handshake types, ClientHello, ServerHello, HelloRetryRequest, alerts. Decoded
extensions: server name, ALPN, supported groups, supported versions, key share. Others are kept as
bytes. Common cipher suites and groups are named, X25519MLKEM768 included.

**Not implemented.** Decryption, certificates, reassembly of records and handshake messages, SSL 2,
DTLS.

**Behavior**

- A segment is recognized by a valid content type, version and length. A segment that starts within a
  record stays TCP data.
- A record or message that continues later in the stream is a note, and what is present is decoded.
  The note gives the whole length and the part that is present.
- TLS does not mark encrypted handshake records. One is decoded only if its type and length are
  plausible; after a change cipher spec, only a hello message that fits is. Otherwise it is shown as
  "Encrypted or Continued Handshake Data". This is a heuristic: a wrong guess is unlikely, not
  impossible.
- An alert is decoded only if it is 2 bytes long and no change cipher spec comes before it in the
  segment.
- `tls::client_hello_sni` finds the server name in contiguous stream bytes. It reads the first record
  only, and refuses names that are not visible ASCII.
