---
status: accepted
---

# Credential artifacts are addressed per side

A credential that produces public and private material declares a distinct artifact name for each side. Each name owns its generations, dependencies, path, and proof; groups and output mechanisms consume those names rather than an implicit side of the credential. Each artifact commits atomically, but publishing a pair requires two renames. Shared operation identities distinguish a complete pair from an interrupted publication. Deriving public material from private material does not implicitly schedule a generative downstream operation. This extends ADR-0033's per-side landing names and preserves ADR-0008's rule that `path` resolves one file.
