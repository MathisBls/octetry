# MQTT

Specification: MQTT 3.1.1 and 5.0 (OASIS).

Port: TCP 1883.

**Implemented.** Connection, answer, publication, subscriptions, confirmations.

**Not implemented.** Properties of version 5, last will, user name, MQTT over TLS or WebSocket.

**Behavior**

- The password is never decoded: octetry only says that there is one.
- The version is known only at the connection: in version 5, the content of a publication starts
  with its properties.
- A segment that starts in the middle of a message is recognized most of the time and left as
  TCP data.
