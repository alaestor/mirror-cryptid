---
tags:
  - type/plan/task
  - scope/core
  - scope/plugins
status: todo
blocked-by:
  - "[[plan/13-deployment-projection/01-grilling-the-projection]]"
---

Give the plugin contract a verb that publishes the **role vocabulary** for the files a
plugin writes into a generation, per
[ADR-0080](../../docs/adr/0080-a-plugin-publishes-a-role-vocabulary-for-the-files-it-writes.md).
It lands before the `path` verb, which cannot answer a file without it.

The shape is `export`'s: a flat map the plugin owns and core never interprets. Here it maps
a role name to the plugin's own filename -- `pgp` answers roughly `{"private": "key.pgp",
"certificate": "cert.pgp", "revocation": "revocation.pgp"}`, `ssh` `{"private": "key",
"public": "key.pub"}`, `age` `{"identity": "identity.txt", "recipient": "recipient.txt"}`,
`age-encrypt` `{"sealed": "sealed.age"}`. Core joins the filename onto a generation
directory and refuses if it is not there; it does not learn what "private" means.

> [!NOTE]
> **The verb's name is not settled.** `roles` is the working name because it publishes the
> vocabulary rather than performing a lookup, but `files` and `locate` are both defensible.
> Settle it with the operator before writing the contract, since the name is contract
> surface once it ships.

This is a **mandatory** verb on every plugin, so it bumps `plugins.CONTRACT_VERSION` to 2
per [ADR-0047](../../docs/adr/0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md)
-- `KNOWN_CONTRACTS` and the conformance harness move with it.

# Tasks
- [ ] Settle the verb's name with the operator
- [ ] `docs/plugins.md`: the verb's row in the contract table, its answer's shape, and the
      rule that core never interprets the keys
- [ ] `plugins.py`: bump `CONTRACT_VERSION`/`KNOWN_CONTRACTS`, validate the answer's outer
      shape only (a flat string→string map, non-empty)
- [ ] Implement it in `pgp`, `age`, `ssh`, `yubikey`, and the `age-encrypt` mechanism,
      sourcing filenames from each plugin's existing `constants.py` rather than restating
      them
- [ ] Conformance: the verb is part of the fake tier -- it touches no hardware and needs no
      vault, so every existing fixture should exercise it
- [ ] Decide what a target with no files answers (an empty map, or a refusal)
