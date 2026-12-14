---
status: superseded by ADR-0032
---

# `certifiedBy` is a co-residency claim for a sign-capable subkey

A sign-capable subkey's binding signature carries an embedded backsig authored by the subkey itself, so naming a `certifiedBy` primary is representable only when both secrets were present at one moment, in the vault for `copy-to-card` or on the card for `generate-on-card`. This follows from what a backsig asserts rather than from any one tool's limitations. Encrypt-capable and authenticate-capable subkeys need no backsig, since their binding is made from material the primary already holds, so the refusal is scoped to sign-capable subkeys and enforced at evaluation, where the pairing is knowable with no token in hand.
