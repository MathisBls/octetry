# ADR 0010: The right to capture on Linux

Status: accepted

**Context.** Linux reserves capturing to administrators. A user who started the whole application
with `sudo` got it working, with a stream of `dconf` warnings, and with a web view and every
dissector running as root. File capabilities (`setcap`) avoid that, but need a terminal, are lost at
each update, and made the window appear after 26 seconds in our test.

**Decision.** When libpcap refuses for lack of rights, the application starts itself through
`pkexec` with `--record <interface> <filter>`. The desktop shows its password dialog. That process
opens no window and dissects nothing: it writes pcapng on its output, which the application copies
to its temporary file. It ends when its input closes, so it cannot outlive the window. The `.deb`
installs a polkit policy that explains the request and keeps the authorization for a few minutes. It
covers `--record` only.

**Rejected.**

- Capabilities set by the package: every local user could then capture without a password.
- A separate helper program: a second binary to build, install and find, for the same rights.

**Consequences.** Without polkit or its dialog, the capture fails with a message that says so.
During the few minutes when the authorization is kept, other programs of the same session could
start a capture too. An AppImage is run as administrator from where the user stored it. macOS has
the same question with `/dev/bpf*`, not answered yet.
