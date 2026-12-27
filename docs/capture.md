# Live capture

`octetry-capture` captures through libpcap or Npcap, loaded when first used. Reading capture files
never needs them. Design: [ADR 0008](adr/0008-live-capture.md).

## Verification status

Verified on Windows 11 with Npcap on 2026-12-26, and on Ubuntu and macOS (Apple silicon) in GitHub's
machines on 2026-12-27.

| Part | Checked |
|---|---|
| Npcap missing, file that is not a DLL, DLL without the pcap functions | For real, on Windows 11 |
| Lists, times, lengths, filters, errors, stop, release of memory | Against a fake library, on Windows |
| Npcap present: loading, listing 14 interfaces, capturing on Ethernet and loopback | For real, on Windows 11 |
| Wi-Fi, promiscuous mode, missing rights | Not checked |
| Linux and macOS: listing interfaces, capturing pings on loopback | For real, with the command line |

The fake library shares its struct declarations with the real code: only the real captures above can
reveal a layout that differs from the installed library.

## What to install

| System | Component | Right to capture |
|---|---|---|
| Windows | [Npcap](https://npcap.com), installed by the user | Administrator, if Npcap was installed with that restriction |
| Linux, 64-bit | libpcap 1.x from the distribution | The application asks for a password, see below. The command line needs `CAP_NET_RAW`, or `sudo` |
| macOS | Nothing: libpcap is part of the system | Read access to `/dev/bpf*` |

The free edition of Npcap is limited to five installations. Other platforms report `Unavailable`.

## Password on Linux

Start the application normally, never with `sudo`. If you may not capture, it runs a second process
through `pkexec`, and your desktop asks for an administrator password. octetry does not see it. Only
that process has administrator rights: it has no window, records one interface, and ends with the
capture. Everything that reads packets keeps your own rights. See [ADR 0010](adr/0010-linux-rights.md).

This needs polkit, which common desktops include, and its password dialog. With the `.deb`, the
system remembers the password for a few minutes. An AppImage installs no polkit rule: the dialog
is the generic one, and may ask every time.

## Which program is talking

During a live capture, the application names the program behind each conversation, when the system
says so while the connection exists. Otherwise it is shown as unknown, never guessed. On Linux and
macOS, only your own programs are named. The names are not saved in capture files. See
[ADR 0012](adr/0012-programs.md).

## Without a capture library, on Windows

Windows 10 and 11 include a capture tool, `pktmon`. In PowerShell, as administrator:

```powershell
pktmon start --capture --comp nics --pkt-size 0 --file-name "$HOME\traffic.etl"
```

```powershell
pktmon stop
```

```powershell
pktmon etl2pcap "$HOME\traffic.etl" --out "$HOME\traffic.pcapng"
```

Then open `traffic.pcapng` in octetry. A capture shows the sites you visit, and everything that is
not encrypted: do not share it lightly. These commands come from the Microsoft documentation and have
not been tried with octetry yet.

## Use

```sh
cargo run -p octetry-capture --example list_interfaces
```

```rust,no_run
use octetry_capture::{Capture, CaptureError, Event, Options};

fn capture(interface: &str) -> Result<(), CaptureError> {
    let options = Options { filter: Some("tcp port 443".into()), ..Options::default() };
    let mut capture = Capture::open(interface, &options)?;
    let stop = capture.stop_handle(); // Clone it into the thread that decides when to stop.
    loop {
        match capture.next_packet()? {
            Event::Packet(packet) => println!("{} bytes", packet.data.len()),
            Event::Timeout => {} // Idle: a chance to refresh the display or to call stop.stop().
            Event::Stopped => return Ok(()),
        }
    }
}
```

## Behavior

- A packet is borrowed from the library until the next call. Copy it to keep it.
- `next_packet` returns within the read timeout, which is kept between 1 ms and 1 s.
- The snapshot length is at most 256 KiB, like the record limit of the file reader.
- Times are in nanoseconds if the library grants that precision, otherwise in microseconds.
- The link type is converted from the `DLT_` value of the library to the `LINKTYPE_` value of files.
- An empty interface list may mean that the right to capture is missing.
- Counters are 32 bits wide, wrap, and depend on the platform.
- Promiscuous mode is off by default. Capture only on networks where you are allowed to.

## Sources

pcap(3) manual pages and `pcap/pcap.h` from <https://www.tcpdump.org>, the
[link type registry](https://www.tcpdump.org/linktypes.html), the
[Npcap guide](https://npcap.com/guide/), and the Microsoft documentation of `LoadLibraryEx`.
