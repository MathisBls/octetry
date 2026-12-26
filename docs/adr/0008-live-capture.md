# ADR 0008: Live capture

Status: accepted

**Context.** Capturing needs a system component: libpcap on Linux and macOS, the Npcap driver on
Windows. octetry must build and start without either, since most of its use is reading files.

**Decision.**

- `octetry-capture` loads the library at run time with `libloading`, on first use. Neither the SDK
  nor the driver is needed to build. If loading fails, the caller gets `CaptureError::Unavailable`,
  whose text says what to install. A failure is not cached, so a retry works after installing.
- On Windows, only `<system directory>\Npcap\wpcap.dll` is tried, by full path. The directory comes
  from `GetSystemDirectoryW`, not from the environment. `LoadLibraryEx` receives
  `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`, so dependencies such as
  `Packet.dll` cannot come from the current directory, the application directory or `PATH`.
- The library is never unloaded: function pointers stay valid without tracking lifetimes.
- This crate is the only one with `unsafe`. Its lints deny it, and the `ffi` module alone allows it,
  with a `SAFETY` comment on every block. The module exposes safe types only.
- A capture stops through an atomic flag read between reads, not through `pcap_breakloop`, which
  must not run on a closed handle and only wakes a blocked reader on some platforms and versions.
- pcap(3) warns that the read timeout may not end a read on an idle interface. Outside Windows, the
  handle is therefore non-blocking, and `next_packet` looks again every 10 ms at most until the
  timeout. The cost is a few wakeups on an idle interface, and up to 10 ms of delay.

**Npcap license.** Read on 2026-12-26 at <https://github.com/nmap/npcap/blob/master/LICENSE> and
<https://npcap.com>:

- Npcap is not open source. It "may not be redistributed" without special permission. Shipping it
  inside a product requires the commercial OEM redistribution license.
- The free edition covers five installations. Copies used solely with Nmap, Wireshark or Microsoft
  Defender for Identity do not count. octetry is not in that list, so the limit applies to its users.
- For authors of other software, the license recommends asking users to download and install Npcap
  themselves.

So octetry neither includes nor downloads Npcap: users install it themselves. This is a reading of
the text, not legal advice. The license also restricts use "in other software"; the Nmap Project can
confirm how that applies here.

**Rejected.** The `pcap` crate links to the library, so it needs the SDK to build and the DLL to
start. Native `AF_PACKET` and BPF backends would mean one implementation per system, and would not
remove the need for a driver on Windows.

**Consequences.** The struct layouts are written by hand and nothing checks them against the
installed library. 32-bit Unix is refused, because the width of `time_t` depends on how libpcap was
built. What has been verified is listed in [capture.md](../capture.md).
