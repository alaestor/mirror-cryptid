---
status: accepted
---

# `proof` is a mandatory verb, answered per target and tri-state

`proof` is a functional round-trip check, separate from `verify`, that confirms a credential and its derived artifacts work rather than merely exist. It was first designed as optional per plugin, with an absent implementation meaning inapplicable, but building it showed applicability to be a property of the target, and an absent implementation to be indistinguishable from a broken one. Every plugin therefore implements it, answering `proved`, `failed`, or `not-applicable` with a reason per target, and because it costs a hardware touch it is invoked deliberately and keeps no record, since re-running it is cheap enough to be its own.
