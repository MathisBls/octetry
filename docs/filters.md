# Display filters

A display filter selects packets by what was decoded in them. It is checked before use: a misspelt
field or a value of the wrong type is an error that shows where the problem is.

```text
tcp.prot == 443
^^^^^^^^
unknown field `tcp.prot`, did you mean `tcp.port`?
```

## Quick start

| Filter | Keeps packets |
|---|---|
| *(empty)* | all of them |
| `tcp` | that contain TCP |
| `192.168.1.10` | that mention this address |
| `10.0.0.0/8` | that mention an address of this subnet |
| `port 443` | with this port, whatever the transport |
| `"example.com"` | with a decoded text that contains it |
| `tcp.port == 443 and not ip.src == 10.0.0.0/8` | that satisfy both conditions |
| `malformed` | that contradict a specification |

## Shortcuts

A value written alone searches **every field of its type**, in all protocols:

- an IPv4 or IPv6 address, with or without `/prefix`, or a MAC address;
- `port` followed by a number or a range: `port 443`, `port 8000..8100`;
- a text between double quotes, searched inside text fields, ignoring ASCII case. Host names are the
  usual target. It does not search raw payloads.

An address may therefore match in a field other than the source or destination, such as the address
inside a reply. Write `ip.addr == 1.1.1.1` to limit the search to endpoints.

A number alone is refused, because it could be a port, a length or a packet number. An unquoted
name such as `example.com` is refused too: it reads as a field name. Shortcuts combine with
everything else: `port 443 and 10.0.0.1`.

## Presence

A protocol or field name alone tests its presence. **This includes flags**: `tcp.flags.syn` keeps
every packet with a decoded SYN bit, set or not. Write `tcp.flags.syn == 1`, or `== true`, to test
its value. A field that is announced but could not be read is not present.

## Comparisons

| Symbol | Word | Applies to |
|---|---|---|
| `==` `!=` | `eq` `ne` | every field with a value |
| `>` `>=` `<` `<=` | `gt` `ge` `lt` `le` | numbers, ports, addresses, times |
| | `contains` | text and bytes |
| | `in {…}`, `not in {…}` | same as `==`; ranges need an order |

A set holds values and inclusive ranges separated by commas: `tcp.port in {80, 443, 8000..8100}`.
The field is on the left and the value on the right; two fields cannot be compared.

| Type | Values |
|---|---|
| Number, port | `443`, `0x1bb`; signed fields accept `-5` |
| Enumeration | a number, or the displayed name: `ip.proto == TCP`, `== "Not present"` |
| Boolean | `true`, `false`, `1`, `0` |
| IPv4, IPv6 | `192.168.1.10`, `10.0.0.0/8`, `2001:db8::1`, `fe80::/10` |
| MAC | `02:00:00:00:00:01` or with `-` |
| Bytes | `02:04:05:b4`, `0x020405b4`, or a text |
| Text | `"text"`; quotes are optional for a single word that is not a field name or a keyword |
| Time | seconds since 1970, with up to nine decimals |

- Names ignore case, and need quotes when they contain spaces. A name shared by several values
  matches all of them. Only values up to 65535 can be designated by name.
- Host bits of a subnet are ignored: `192.168.1.77/24` means `192.168.1.0/24`.
- Comparisons of text are case-sensitive, unlike the quoted shortcut.
- Escapes in text: `\"`, `\\`, `\n`, `\r`, `\t`, and `\xff` for any byte.

## Fields with several values

A field can occur several times, and an alias such as `tcp.port` covers several fields.

- `==`, `<`, `contains`, `in`… are true if **at least one** value satisfies them.
- `!=` and `not in` are true if there is a value and **none** of them is equal. So `tcp.port != 443`
  excludes both directions of an HTTPS connection.
- When the field is absent, both forms are false. `not tcp.port == 443` also keeps packets
  without TCP.

## Combining

From the tightest to the loosest: comparison, `not` (`!`), `and` (`&&`), `or` (`||`). So
`not tcp.port == 80 and udp or arp` reads `((not (tcp.port == 80)) and udp) or arp`. Use parentheses
when in doubt. Field names and keywords ignore case.

## Fields of the packet itself

| Name | Meaning |
|---|---|
| `frame.number` | position in the capture, from 1 |
| `frame.len` | length on the wire |
| `frame.cap_len` | length captured |
| `malformed` | the packet has at least one protocol error |
| `truncated` | the packet was cut short, and has no error |

`malformed` and `truncated` are conditions: alone, they test the value. They never apply to the same
packet.

## Limits

A filter is limited to 4096 bytes and 64 nested parentheses. Regular expressions, arithmetic,
slices (`eth.src[0:3]`) and searches in the raw packet are not supported.

## In code

```rust
let filter = Filter::compile(source, engine.registry())?;
let view = engine.dissect(packet, filter.detail(), &mut dissection);
if filter.matches(&packet, view) { /* … */ }
```

`Filter::detail` tells whether the cheaper `Detail::Layers` is enough. `FilterError::span` locates an
error in bytes, `FilterError::render` draws it for a terminal, and `complete` lists the names that
start with a prefix.

## Performance

Measured on 2026-12-26 with an AMD Ryzen 7 9800X3D, Windows 11, Rust 1.94.1, while other builds
were running on the machine: expect better numbers when it is idle. One TCP packet of 566 bytes.

| Filter | Evaluate | Compile |
|---|---|---|
| *dissection of the packet, for comparison* | 345 ns | |
| `tcp` | 7 ns | 0.6 µs |
| `ip.proto == TCP` | 29 ns | 155 µs |
| `ip.addr == 10.0.0.0/8` | 44 ns | 1.3 µs |
| `tcp.port == 443` | 60 ns | 1.2 µs |
| `udp.port == 443`, absent | 58 ns | 1.2 µs |
| `10.0.0.9`, absent | 79 ns | 0.6 µs |
| `ip.src == 10.0.0.0/8 and tcp.port in {80, 443, 8000..8100} and not tcp.flags.reset == 1` | 141 ns | 3.1 µs |

Compiling a comparison with an enumerated field is slower because its names are listed first.

```sh
cargo bench -p octetry-filter --bench filter -- --warm-up-time 0.5 --measurement-time 2 --sample-size 50
```
