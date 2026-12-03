# ADR 0003: Diagnostics instead of errors

Status: accepted

**Context.** `Result<Tree, Error>` would lose the fields decoded before the error.

**Decision.** Dissection always yields a result with typed, located diagnostics. Severity derives from
the kind. `Stop` proves that a diagnostic was submitted.

**Consequences.** Callers must look at `status()`: the absence of a Rust error does not mean that the
packet is valid.
