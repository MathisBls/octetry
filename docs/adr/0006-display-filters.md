# ADR 0006: Display filters

Status: accepted

**Context.** Users of packet analyzers know a filter syntax by heart, and beginners do not. Filters
run on every packet of a capture, and are typed by hand, with mistakes.

**Decision.**

- A separate crate, `octetry-filter`, that relies only on `FieldSpec` and `ProtocolSpec`. Adding a
  protocol makes its fields filterable without a change here.
- Familiar syntax, written from its public behavior. The parser is hand-written: the grammar is
  small, and error messages matter more than its length.
- The lexer does not classify words. `1:2`, `443` or `TCP` gets its meaning from the type of the
  field it is compared with, so an error can say what that field expects.
- Types are checked when compiling. Evaluation cannot fail.
- Every scalar value maps to a `u128` that keeps its order. Equality, order, subnets, sets and
  enumeration names all become one operation: is this key in these sorted ranges?
- `!=` means that no occurrence is equal. The other reading, "some occurrence differs", makes
  `tcp.port != 443` keep nearly all HTTPS traffic. `!=` is false when the field is absent, so that it
  still selects packets of that protocol.
- A flag alone tests presence, like any other field. A rule for booleans only would surprise users
  coming from other tools.
- Values alone (`10.0.0.1`, `port 443`, `"example.com"`) search by type. They cannot be confused with
  a field name. Bare numbers and bare host names could, and are refused with advice.

**Consequences.**

- Evaluation scans the fields of the packet once per comparison, without allocation. The parser
  bounds length and depth, so recursion is bounded as well.
- `Filter::detail` lets callers skip the tree when a filter only needs layers.
- A label table is a function from value to name. Finding a name means trying values 0 to 65535,
  about 0.15 ms per enumerated field and per compilation. A field with names above that needs a
  reverse table in `FieldSpec`.
- A shortcut searches fields added later too: results may grow when a protocol is added.

**Rejected.** A parser generator or combinator library: one more dependency for a dozen rules. A
bytecode machine: the tree is already much cheaper than dissection.
