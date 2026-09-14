---
status: superseded by ADR-0041
---

# `pgp` accepts `hardware` exposure for a primary

Refusing hardware exposure for a certification primary would be cryptid deciding an operator's threat model for them, so a primary may be hardware-exposed, and sign, encrypt, or authenticate subkeys may be minted offline for later landing. Because the OpenPGP applet's SIG slot holds one key and `oct admin generate` remints it on every invocation, the schema refuses a primary and a sign-purpose subkey landing on the same device at evaluation, rather than offering the operator a confirmable step that would destroy their sole certifier. A sole certifier on one token is a `verify` finding whose severity the operator sets, since break-glass is the operator's own convention and not cryptid's structure.
