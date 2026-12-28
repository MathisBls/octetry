<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-on-dark.png">
    <img src="assets/logo-on-light.png" width="144" alt="octetry logo: a ring of eight segments, one of them lit">
  </picture>
</p>
<h1 align="center">octetry</h1>
<p align="center"><strong>Network traffic you can actually read.</strong></p>

Wireshark can tell you almost anything about a packet. Finding it on the screen is the hard part.
octetry is a desktop packet analyzer, written in Rust, that starts from the other end: say what
happens in plain words, show what is wrong, and keep the detail one click away.

![The octetry window: each packet has a plain sentence, and the selected one is explained on the right](docs/images/packets.png)

> **Early version.** octetry is developed and used on Windows 11 only. On Ubuntu and macOS, we have checked
> that it installs, opens and captures, and little more.
> [What is verified, and what is not](PROGRESS.md).

## Why octetry

**A sentence before the numbers.** "Asks for the address of www.example.com" comes first,
and the technical summary, `Query A www.example.com`, stays next to it.

**Problems explained.** What was found, what was expected, the usual harmless cause, and what to
check. A packet cut short by the capture is never presented as a broken one.

**Exchanges put back in order.** Pick a conversation and read what both sides said, even if the
segments arrived late or twice.

**Large files stay on disk.** Only a small index is kept in memory.
[Measurements](#performance).

**Built for hostile input.** Every crate that parses packets forbids `unsafe` code and is tested
against random and corrupted data.

## Get started

Download the file for your system from the
[releases](https://github.com/Prismo-Studio/octetry/releases). On Windows, it is the one that ends in
`-setup.exe`. The installers are not signed yet, so Windows and macOS show a warning first; the
`SHA256SUMS` file lets you check your download.

<details>
<summary>Build it yourself</summary>

You need [Rust](https://rustup.rs) 1.89 or later,
[Node.js](https://nodejs.org) 24, and the
[Tauri prerequisites](https://tauri.app/start/prerequisites/) of your system.

```sh
cd apps/desktop
npm ci
npm run tauri build
```

The installer is written to `apps/desktop/src-tauri/target/release/bundle`.

</details>

### 1. Explore the example

On the first screen, choose **Explore an example**. It is a small made-up capture: a computer joins a
network, opens two web sites and meets a few problems. A short tour shows what to look at.

### 2. Bring your own traffic

- **Open a capture**: any `.pcap` or `.pcapng` file, including those saved by Wireshark or tcpdump.
  Dropping it on the window works too.
- **Capture live**: pick a network card and watch packets arrive, with incoming and outgoing ones told
  apart. Windows needs [Npcap](https://npcap.com/#download), the driver that Wireshark also uses. Its
  license does not let us include it.

No Npcap on Windows? [The system can record a capture by itself](docs/capture.md#without-a-capture-library-on-windows).
Only capture networks you own or are allowed to observe.

### 3. Read a packet

Click a row. The panel says what the packet does, then lists its parts. Click a field to learn what it
means and see its exact bytes.

### 4. Follow a conversation

**Conversations** lists who talked to whom. Click one to read the exchange. Without encryption, the
content is there. With HTTPS, you see which site was visited, not what was said.

![A web page requested and received, both sides shown in order](docs/images/exchange.png)

### 5. Find what is wrong

The triangle at the top counts the packets with a problem and shows only those. In the timeline, red
bars mark the moments where they happened: click one to go there.

![A damaged packet, with the cause and what to check](docs/images/problem.png)

### 6. Filter

| Type | To keep |
|---|---|
| `dns` | one protocol |
| `192.168.1.10` | everything about an address |
| `port 443` | a port, in both directions |
| `"example.com"` | packets that mention a name |
| `tcp.port == 443 and not ip.src == 10.0.0.0/8` | a precise combination |

A mistake is underlined, with a suggestion. The export button saves what the filter keeps.
[Full guide](docs/filters.md).

## From the command line

```console
$ octetry read fixtures/demo.pcap --filter dns
   No.          Time  Source             Destination        Protocol  Length  Info
     8      0.086600  192.168.1.10       1.1.1.1            DNS           75  Query A www.example.com
     9      0.098400  1.1.1.1            192.168.1.10       DNS           91  Response A www.example.com → 203.0.113.80
```

<sub>Real output, shortened.</sub>

`cargo install --path crates/octetry-cli` installs it. `octetry show FILE 8` explains a packet,
`octetry stream FILE 3` prints an exchange, decrypted with `--keys KEYS`, and `octetry read FILE --json` feeds other tools.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/flow-dark.svg">
  <img src="docs/images/flow-light.svg" alt="A file or a network card gives raw bytes. octetry opens their layers, keeps a small index and puts conversations back in order, then shows plain sentences">
</picture>

A packet is a set of envelopes, each inside the next. octetry opens them one at a time.
Here is packet 8 of the example:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/envelopes-dark.svg">
  <img src="docs/images/envelopes-light.svg" alt="Packet 8 of the example: an Ethernet envelope contains an IP one, which contains a UDP one, which contains a DNS question">
</picture>

### What a checksum is

A checksum is a small number sent with the data, so that the receiver can notice damage. For the IPv4
header, the sender adds up the header, two bytes at a time, and sends the opposite of the result.

Here is packet 8 of the example, in hexadecimal:

```text
4500 003d 1234 4000 4011 [64c8] c0a8 010a 0101 0101
```

1. Add everything except the checksum, in brackets: `19b36`.
2. That is too long for two bytes. Add the extra `1` back: `9b36 + 1 = 9b37`.
3. Take the opposite, which is what is missing to reach `ffff`: `ffff − 9b37 = 64c8`.

`64c8` is what the packet carries: the header is intact. If a single bit had changed on the way, the
two numbers would differ, and octetry would show both.

One trap: many computers let the network card fill in this number. A capture made before the card shows
it empty. octetry recognizes this case and does not report it as damage.

## Performance

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/speed-dark.svg">
  <img src="docs/images/speed-light.svg" width="720" alt="Time until a capture is ready: 0.52 s for 256 MiB, 1.01 s for 512 MiB, 1.82 s for 1 GiB, 3.74 s for 2 GiB">
</picture>

Once the capture is open, a screen of packets takes about 1.3 ms, whatever the size of the file. The
2 GiB file raised the memory of the application process to 317 MiB, its web view not included.

Measured with 0.1.0 on one computer (Ryzen 7 9800X3D, Windows 11), with synthetic captures that the
system already had in its cache. A first read from a slow disk takes longer.
[Method and more numbers](docs/performance/README.md).

## What it reads

| | |
|---|---|
| Files | pcap and pcapng |
| Network | Ethernet, VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, IGMP, LLDP, spanning tree |
| Transport | TCP, UDP, with reassembly and checksums |
| Web and names | DNS, DHCP, HTTP/1.x, TLS handshakes, QUIC headers, NTP, SSDP |
| Your own HTTPS | TLS 1.2 and 1.3 decrypted [with the key file of your browser](docs/decryption.md), HTTP/2 |
| Servers | SSH, FTP, SMTP, POP3, IMAP, SMB headers, SNMP, MQTT |
| Calls and games | STUN, SIP, RTP |
| Tunnels | WireGuard, VXLAN, GRE |
| Live capture | The program behind each conversation, when the system tells |
| Languages | English, French, Spanish, German, Russian |

**Not there:** QUIC decryption and HTTP/3, Wi-Fi frames, name and country of addresses, and the
hundreds of other protocols that Wireshark knows. If you need them today, use Wireshark: it is
excellent at them.

## Get involved

A new protocol is a good first contribution: a dissector is one file, and the engine does not change.
[CONTRIBUTING.md](CONTRIBUTING.md) walks through it, and the
[architecture overview](docs/architecture/overview.md) shows where things are. Found a crash or a wrong
value? A small capture that shows it is the best bug report there is, once private data is removed.

octetry is an independent implementation based on public specifications. It contains no Wireshark code
and is not affiliated with the Wireshark project.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
