# ADR 0012: The program behind each connection

Status: accepted

**Context.** During a live capture, the first question is often which program is talking. Packets do
not say it. The system knows which process owns a socket, but only while that socket exists.

**Decision.** Twice a second, the application asks the system for its sockets, and compares them with
the conversations active in the last three seconds. A TCP connection must match on both ends. A UDP
socket must match on its port and address, the most precise one first. What was learned is kept
until the capture is closed.

| System | Source |
|---|---|
| Windows | `GetExtendedTcpTable`, `GetExtendedUdpTable`, then the file of the process |
| Linux | `/proc/net`, then the open files of each process |
| macOS | `lsof`, part of the system |

**Unknown rather than guessed.** Nothing is deduced from a port or a server name. The program is
unknown if the connection ended before the system was asked, if the process belongs to another user
and the system hides it, if two programs share the port, or if two were seen for one conversation.

**Rejected.**

- Kernel events (ETW, eBPF): they would see short connections too, but need administrator rights
  and one large implementation per system.
- The Linux process that records as root could see every user. It stays limited to recording.
- `libproc` on macOS: large C structures to declare by hand, for what `lsof` already prints.

**Consequences.** Short exchanges, such as DNS requests, are often unknown. The name is that of the
file: Windows services appear as `svchost`. Capture files do not keep the names. Between two
programs of the same computer, the client is shown.
