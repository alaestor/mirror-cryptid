---
tags:
  - type/plan/segment
  - scope/core
blocked-by: []
---

Two things about the vault and the plugin session that turned out to be under-specified,
found while settling the destructive-step signal
([ADR-0062](../../docs/adr/0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md)).
Neither is blocked on hardware, on the conformance harness, or on anything in segments 07
through 09; both are small, and both are the kind of defect that gets harder to see the
longer the surrounding prose describes something else.

- **Closing a vault the current process did not open.** The operator's own workflow is to
  open the vault, inspect `private/`, and close it — across separate invocations. The
  age-tarball backend cannot: `close` seals with the passphrase it remembered from its own
  `open`, so a fresh process refuses and leaves the material in the clear.
  [ADR-0028](../../docs/adr/0028-sealing-a-vault-needs-the-passphrase-that-opened-it.md) has
  been corrected — the backend prompts rather than refusing, and an operator-exported
  `CRYPTID_VAULT_PASSPHRASE` is explicitly not what its "persisting the passphrase"
  rejection was about — but the code still does the old thing.
- **The plan-honesty rule, now that it is written down.**
  [docs/plugins.md](../../docs/plugins.md#what-plan-may-say-and-in-which-direction-it-may-be-wrong)
  states it and `plugin_yubikey` obeys it; what remains is checking the other three plugins
  against it deliberately rather than by assumption, now that there is a rule to check
  against.

> [!NOTE]
> The design is settled — this segment implements and verifies, it does not decide. Every
> decision behind it landed in the grilling that produced ADR-0062: the ceiling is a bound
> rather than a precondition (ADR-0049, corrected), `plan` may overstate work and never
> understate it, and it may never overstate destruction.

# Associated Tasks

%% LANDMARK %%
