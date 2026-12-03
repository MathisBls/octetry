# ADR 0001: Fields in a pre-order arena

Status: accepted

**Context.** Fields must be navigated, highlighted, filtered and repeated, without one allocation each.

**Options.** Nested `Vec<Field>` are simple but allocate for every parent. An arena with linked
siblings allows late insertion but scatters traversal. A pre-order arena that stores the end of each
subtree keeps every subtree contiguous in one `Vec`.

**Decision.** Pre-order arena. A node takes 48 bytes on 64-bit targets, checked at compile time.
Groups are built with a closure, so they are always closed, even after an error.

**Consequences.** A closed node cannot receive children, which suits sequential parsing. Finding a
field is a linear scan of a few dozen nodes.
