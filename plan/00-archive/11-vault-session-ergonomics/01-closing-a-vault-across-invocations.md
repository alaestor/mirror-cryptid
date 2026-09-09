---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by: []
---

Make the manual open/inspect/close bracket work for both backends, and let an operator
supply the vault passphrase from their own environment rather than typing it twice.

The decision is recorded in
[ADR-0028](../../docs/adr/0028-sealing-a-vault-needs-the-passphrase-that-opened-it.md),
already corrected on both counts; this task is the code catching up to it.

> [!CAUTION]
> `close` seals *before* it deletes `private/` (`age.py`'s existing ordering). A prompt
> added in the wrong place must not move that: the material is only safe to remove once it
> is committed to the container.

> [!NOTE]
> `apply` already tolerates an open vault and never closes one — `Session.unlock`
> short-circuits on `status().is_open`, and `__exit__` only discards in-memory secrets.
> Nothing about that needs changing; it is written here so it is not "fixed".

# Tasks
- [x] `age.py`'s `close` prompts for the passphrase when it has none remembered, inside the
      backend, rather than refusing — `Vault.close`'s signature does not widen, which is
      what keeps the five verbs silent about what is underneath them
- [x] `CRYPTID_VAULT_PASSPHRASE` is consulted wherever core or a backend would prompt for
      *the vault's* passphrase — `open`, `close`, `Session.unlock`, `rekey`, `init` — and
      nowhere else; a PIN producer is a separate, declared mechanism (ADR-0059)
- [x] Set-but-wrong and set-but-empty refuse, naming the variable, rather than falling back
      to a prompt: a fallback makes a broken wrapper indistinguishable from an unset one
- [x] Tests for the round trip that motivated this — open in one process, close in another,
      for both backends
- [x] Check `docs/state.md` and `docs/plugins.md`'s backend section for prose that still
      says a foreign process cannot close an age vault
