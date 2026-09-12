---
status: accepted
---

# A landing is addressed per side, not per pairing

A landing's flattened name had no `class` of its own, which contradicted the rule that every artifact resolves to one file per generation and is exactly `secret` or `public`. The name therefore splits in two, one per side, each carrying its own class and resolving to the one file the owning plugin writes there, so `path` needs no landing-specific case. A plugin's own bookkeeping about a landing, such as a record of observed card state, is not a second artifact on a side that already has one, and never becomes a `path`-addressable name.
