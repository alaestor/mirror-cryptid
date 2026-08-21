# Credential composition is declared schema structure, not rule co-output mechanics

Relationships between related credentials (e.g. a resident key and its break-glass pair)
are declared explicitly in the schema as structure — nesting or an equivalent explicit
field — never inferred from a rule producing several outputs together, and never parsed
out of a naming convention. We originally modeled the resident/break-glass relationship as
a rule having structural "co-outputs" implicitly linked by having come from the same rule;
that was rejected because it makes cryptid attach relational meaning to something not
visibly declared, which `principles.md`'s anti-magic invariant forbids. A rule can still
produce several named artifacts in one generative operation — provisioning still happens
in one hardware-touch session — but cryptid attaches no meaning to their being co-outputs
beyond "this rule produced these." Any relationship the operator wants tracked (and
targetable — e.g. rotating a whole composed unit at once) is a plain schema fact sitting
next to the names.
