# ADR 0002: Results do not borrow the packet

Status: accepted

**Context.** The reader overwrites its buffer. A tree holding `&'a [u8]` could not be reused for the
next packet, nor cached together with its buffer without a self-referential structure.

**Decision.** The tree stores byte ranges. `DissectionView<'a>` pairs it with the packet and resolves
them into borrowed values.

**Consequences.** Allocations are reused and results move between threads, in safe Rust. Reading a
byte field costs a bounds check. Numbers and addresses are stored by value, 16 bytes at most.
