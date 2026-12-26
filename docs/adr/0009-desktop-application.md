# ADR 0009: Desktop application

Status: accepted

**Context.** The application must stay responsive with millions of packets, start fast, and look
like a current desktop program on three systems.

**Decision.**

- **Tauri 2 and Svelte 5.** The window uses the web view of the system, so no browser is shipped.
  All analysis stays in Rust.
- **Packets stay on disk.** Memory holds a 32-byte index entry and an 8-byte mark (protocol, flags)
  per packet. The interface asks for the rows on screen, and for one packet at a time when it is
  selected.
- **The interface never receives a path.** Rust opens the file dialogs. The page can neither read nor
  write files, and may load nothing from the network.
- **A live capture is a file.** Packets go to a temporary pcapng file, read while it grows. One code
  path serves both cases. The folder is private to the process, locked, and removed at exit; the next
  start removes what a crash left behind.
- **Answers carry a generation.** A slow answer about a previous file or filter is dropped.
- **Limits.** 50 million packets per file, 8 GiB per live capture.
- **A workspace of its own**, `apps/desktop/src-tauri`, so that the libraries and the command line do
  not need the dependencies of a window system.

**Rejected.** Electron ships a whole browser. `egui` and `iced` are pure Rust, but text layout,
accessibility and theming would cost more work for a lesser result.

**Consequences.** Rendering depends on the web view of each system: WebView2, WebKit, WebKitGTK. Only
the first has been tried. On macOS, quitting from the menu may skip the question about an unsaved
capture.
