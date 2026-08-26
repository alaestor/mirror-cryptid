---
tags:
  - type/plan/segment
  - scope/age
  - scope/core
blocked-by: []
---

The second credential plugin, and the first one that has a partner to work against. `pgp`
mints a lone certify-only primary; a lone key has nothing to encrypt *to*, which is why
half the artifact model is still unexercised. `age` is where that half arrives:

- **`proof`.** [ADR-0010](../../docs/adr/0010-proof-is-a-distinct-operation.md) makes it a
  distinct operation, and `plugin_pgp.py` declines to implement it for a defensible reason
  -- a single node has no round trip to perform. An age recipient and an age identity do.
- **Groups**, their output artifact, and the merged `recipients.txt` -- the first *derived*
  artifact in the tree, and therefore the first test of the dependency graph re-deriving
  something when its inputs change.
- **`policy.mutually-encryptable`**, the group-policy form
  [`docs/protocol.md`](../../docs/protocol.md) chose for the resident/break-glass
  algorithm-compatibility rule. The schema refuses violations today
  (`tests/schema/refused/group-incompatible-algorithms.nix`); nothing yet *acts* on the
  policy at apply time.

No contract extraction here. [`docs/plugins.md`](../../docs/plugins.md)'s YAGNI warning
puts that at the third plugin, and [[plan/06-ssh-and-the-plugin-contract]] is where SSH
gets to fight the shape. Write `age` as concretely as `pgp` was written, and let the
duplication between them stand as evidence for what the third plugin should generalise.

Software-only. Age on a YubiKey goes through the PIV applet via `age-plugin-yubikey`, and
that is [[plan/09-hardware-credentials]]'s problem; a `hardware`-tier age credential is
refused here the same way `plugin_pgp.py` refuses one today.

`docs/artifact-model.md` records three known gaps under
[Known gaps](../../docs/artifact-model.md#known-gaps-and-a-future-rework-of-verify). Two of
them are `proof`-shaped and this is the moment they stop being theoretical: `apply` commits
minted material without proving it works, and core's `verify.check()` gathers a plugin's
`probe` observations and then drops them. The grilling decides whether they close here or
get their own task.

# Associated Tasks

%% LANDMARK %%
