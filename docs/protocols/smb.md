# SMB

Specification: MS-SMB2.

Port: TCP 445 and 139.

**Implemented.** Header of SMB 2 and 3, chained messages, names of the commands and of the
common results.

**Not implemented.** Content of the commands (file names included), SMB 1, compression,
decryption.

**Behavior**

- SMB 1 and encrypted messages are recognized and named.
- A chained message that starts inside a header or after the group is malformed.
