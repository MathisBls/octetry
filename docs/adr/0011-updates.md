# ADR 0011: Updates of the application

Status: accepted

**Context.** Until 0.1.3, users had to come back to the download page to learn about a new version.

**Decision.** At startup, the application reads one file from the latest GitHub release, with the
updater of Tauri. If the version is newer, a card offers it. A click downloads the file, checks its
signature against the public key built into the application, installs it and restarts. A box on the
welcome screen turns the request off.

**Rejected.**

- Updating without asking: a restart would lose a live capture.
- Letting the library install the `.deb`: when polkit refuses, it asks for the password itself.
  octetry calls `pkexec` alone, so that it never sees a password.

**Consequences.** GitHub sees the address of each user who keeps the box on. The private key must be
kept: without it, installed applications accept no update. It does not replace the certificates of
Windows and macOS, whose warnings remain at the first installation.
