# octetry

**Packet analysis you can actually read.**

Wireshark can tell you almost anything about a packet. Finding it on the screen is the hard part.
octetry is a new packet analyzer, written in Rust, that starts from the other end: show what
matters first, say plainly what is wrong, and keep the detail one step away.

> **Early days.** Version 0.1 is a command line tool that reads classic pcap files. The graphical
> interface, filters and live capture are on the [roadmap](ROADMAP.md), not in this release.

```console
$ octetry read fixtures/malformed.pcap
   No.          Time  Source             Destination        Protocol  Length  Info
     1      0.000000  02:00:00:00:00:01  02:00:00:00:00:02  IPv4          74  [malformed IPv4: invalid version 6]
     4      0.000000  192.168.1.10       1.1.1.1            UDP           74  53122 → 53 [malformed UDP: invalid length 4, expected 8 to 40]
     8      0.000000  192.168.1.10       93.184.216.34      TCP           66  53123 → 443 SYN

8 packets, 6 malformed, 0 truncated
```

<sub>Real output, shortened to three of the eight packets.</sub>

## Why octetry

**Problems explained in words.** A bad packet names the protocol, the value found and the values
expected. A packet cut short by the capture is never mistaken for a broken one.

**One bad packet does not end the analysis.** Everything decoded before an error is kept, and
reading goes on with the next packet.

**Big files, small footprint.** Captures are streamed, never loaded. Listing a 1 GiB synthetic
capture of 11.5 million packets peaked at 5.3 MiB of memory
([method and hardware](docs/performance/README.md)).

**Safe by construction.** Packet parsers handle hostile input for a living. Every octetry crate
forbids `unsafe` code, and each parser is tested against hundreds of thousands of random and
corrupted packets.

**Nothing to install around it.** One binary. No libpcap, no Npcap, no Wireshark.

## Try it

You need [Rust](https://rustup.rs) 1.88 or later. From a checkout of this repository:

```sh
cargo run --release -- read fixtures/sample.pcap
```

To install the `octetry` command:

```sh
cargo install --path crates/octetry-cli
```

It also reads from a pipe, and shows packets as they arrive:

```sh
tcpdump -w - -U | octetry read -
```

Run `octetry read --help` for options and exit codes.

## What works today

| | 0.1 |
|---|---|
| Files | Classic pcap: both byte orders, microseconds and nanoseconds |
| Protocols | Ethernet II, IPv4, TCP, UDP |
| Checks | Lengths, versions, IPv4 header checksum, fragments, capture truncation |
| Interface | Command line, one line per packet |

**Not there yet:** pcapng (the default format of Wireshark, next on the list), IPv6, VLAN, ICMP,
DNS, TLS, display filters, reassembly, live capture, and the graphical interface. TCP and UDP
checksums are shown but not verified, and options are not decoded. If you need any of these today,
use Wireshark: it is excellent at them.

## Use it as a library

| Crate | Role |
|---|---|
| `octetry-core` | Dissection engine and contracts, without any dependency |
| `octetry-protocols` | Protocol dissectors |
| `octetry-capfile` | Streaming capture file reader |

Each decoded field knows its type and its exact bytes in the packet. The crates are not published
yet and their API will change before 1.0. Start with the
[architecture overview](docs/architecture/overview.md).

## Get involved

New protocols are a good first contribution: a dissector is one file, and the engine does not
change. [CONTRIBUTING.md](CONTRIBUTING.md) walks through it. Found a crash or a wrong value? A small
capture that shows it is the best bug report there is.

octetry is an independent implementation based on public specifications. It contains no Wireshark
code and is not affiliated with the Wireshark project.

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option.
