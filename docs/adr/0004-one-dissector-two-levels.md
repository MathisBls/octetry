# ADR 0004: One dissector for both levels of analysis

Status: accepted

**Context.** Lists and statistics need less than a full tree. Two parsers per protocol would
eventually contradict each other.

**Decision.** The same code serves both; `Detail::Layers` disables field emission.

**Consequences.** A test checks that both levels agree on any input. In our first measurements the
fast level takes about 26% less time on the full chain, which is modest: the cost is elsewhere.
Filters may later add a level that emits only the fields they need.
