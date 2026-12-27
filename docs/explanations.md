# Explanations

`octetry-explain` holds the words shown next to the technical values, in five languages:
English, French, Spanish, German and Russian (`Lang::ALL`, in the order of every list of texts). It
depends on `octetry-core` only: fields are looked up by name, so it does not need to know the
dissectors.

| Function | Gives |
|---|---|
| `summary(view, lang)` | what the packet does, in one or two sentences |
| `headline(view, lang)` | the same in about 60 characters, for a row of the packet list |
| `field_help(name, lang)` | what a field is, and why one would look at it |
| `protocol_help(name, lang)` | what a protocol is for (`ip` or `IPv4`) |
| `diagnostic_title(&kind, lang)` | the short name of a problem; in English, the text of `kind` itself |
| `diagnostic_help(&kind, lang)` | what a problem means, its usual harmless cause, what to check |
| `port_name(transport, port)` | the service usually found on a port |
| `missing_help(&registry, lang)` | registered names that have no help yet |

## Rules for the texts

- **State only what the packet proves.** A port suggests a service. In
  `asks to open a connection to 93.184.216.34 on port 443 (HTTPS)`, the parentheses name the usual
  service of the port. When data was not decoded, the sentence says that the number proves nothing.
- **Never alarm without grounds.** No packet is called dangerous or an attack. An oddity comes with
  its ordinary causes: a reset is also the normal answer of a closed port.
- **A missing field makes a text vaguer, not wrong.** If addresses were not read, say so.
- **A headline does not repeat the other columns.** Addresses and ports appear only when they are the
  content of the message, as in `Who has 192.168.1.1?`. No final period. A name taken from the packet
  is cut before the words around it, and quoted if it holds spaces or unusual characters.
- **One idea per sentence, no jargon left unexplained.** Keep the terms used by professionals
  (checksum offload, ping, reset), since readers will meet them elsewhere.
- **French**: address the reader as "tu", like the interface, and avoid it when possible. No-break
  space (`\u{a0}`) before `: ; ? !` and inside « ». Avoid building `de` followed by an inserted value
  that could require an elision.
- **Spanish, German, Russian**: the same, with tú, du and ты. Quotation marks are «x», „x“ and «x»,
  without inner spaces.
- **No agreement with an inserted value.** Put a number after a colon, or use `russian(number, one,
  few, many)` for the Russian plural.
- Text taken from a packet is quoted, limited to 80 characters, and control or invisible formatting
  characters are replaced.

## How `summary` chooses

The innermost layer that has something to say wins; otherwise the one below speaks. When an ICMP
layer is present, layers after it are ignored: they belong to the packet that the error quotes.
With `Detail::Layers` there are no fields, so the text stays general.

## Adding a text

Give the five versions in the order of `Lang::ALL`. A missing one does not compile.

- With inserted values: `say!(lang, en, fr, es, de, ru)`, which works like `format!`.
- Without: `lang.pick([en, fr, es, de, ru])`.
- In a table: `("name", [en, fr, es, de, ru])`.

The texts of `Anomaly` and `Malformed` and the length names of `LengthOutOfRange` come from the
dissectors in English. When you add one there, add it to `TEXTS` in `src/diagnostics.rs`, whose first
column is that exact English text, and to the lists of `tests/help.rs`. That test checks only the
texts listed; one that is not translated is shown in English.

## Adding a protocol

1. Add its fields to `src/fields/network.rs` or `src/fields/apps.rs`, in every language.
2. Add the protocol to `src/protocols.rs`.
3. If it deserves a sentence, add a case to `Packet::describe` in `src/summary.rs`, its field names
   to `tests/properties.rs`, and the exact sentences to `tests/summary.rs`.

`tests/help.rs` fails as long as a registered field, alias or protocol has no help.

Port names follow the IANA service registry and common usage.
