---
status: accepted
---

# An on-card PGP keyset is one certificate minted by the primary's landing

`oct admin generate` mints the SIG-slot certification primary and the DEC and AUT subkeys in a single invocation, so the schema models one keyset rather than three independent landings correlated by matching `userids`, which would be composition inferred from string equality. Only the primary's landing calls `generate`, since `--userid` is the primary's field and `--no-dec` and `--no-aut` follow from which subkey credentials name it. A subkey's landing observes the slot and commits its own generation record, which removes the hazard of a subkey's `apply` reminting the primary as a side effect, and a populated slot cryptid did not declare is reported as inventory rather than a warning, with reprovisioning named as the remedy.
