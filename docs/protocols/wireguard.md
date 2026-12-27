# WireGuard

Specification: protocol description at <https://www.wireguard.com/protocol/>.

Port: UDP 51820.

**Implemented.** The four messages: handshake initiation and response, cookie reply, data. A data
message that carries nothing is marked as a keepalive.

**Not implemented.** Decryption, and verification of the authentication codes. Tunnels on another
port stay UDP data.

**Behavior**

- A datagram is accepted only if its type, its three reserved bytes and its size fit.
- Numbers are read with the lowest byte first.
