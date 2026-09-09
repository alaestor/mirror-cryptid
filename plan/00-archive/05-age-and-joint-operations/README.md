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
puts that at the third plugin, and [[plan/00-archive/06-ssh-and-the-plugin-contract]] is where SSH
gets to fight the shape. Write `age` as concretely as `pgp` was written, and let the
duplication between them stand as evidence for what the third plugin should generalise.

Software-only. Age on a YubiKey goes through the PIV applet via `age-plugin-yubikey`, and
that is [[plan/00-archive/09-hardware-credentials]]'s problem; a `hardware`-tier age credential is
refused here the same way `plugin_pgp.py` refuses one today.

`docs/artifact-model.md` recorded three known gaps under
[Known gaps](../../docs/artifact-model.md#known-gaps-and-a-future-rework-of-verify). The
grilling resolved two of them and rewrote the third. `apply` now proof-gates its own commit,
inside the plugin, because that is where the staging area lives; the `probe` gap turned out
to be a missing judgment rather than discarded evidence, and closes as a plugin `Finding`;
the `glance`/`gaze`/`audit` sketch stays unbuilt, narrowed to the one rung that has not
arrived on its own.

The grilling also found that nothing could resolve a group at all -- `manifest.resolve()`
reads a `type` the `groups` submodule never declared -- so the first implementation task is
that dispatch gap and not age.

Seven verbs after this segment, not six. `proof` is mandatory and answers per target
([ADR-0043](../../docs/adr/0043-proof-is-mandatory-and-answers-per-target.md)); a group is
an ordinary target
([ADR-0042](../../docs/adr/0042-any-declared-artifact-is-a-verb-target.md)); `plan` reports
a downstream closure the operator did not name
([ADR-0045](../../docs/adr/0045-apply-re-derives-the-downstream-closure.md)).

# Associated Tasks

%% LANDMARK %%
