---
tags:
  - type/plan/task
  - scope/schema
status: todo
blocked-by: []
---

Seven of sixteen `tests/schema/valid/` fixtures cannot be applied against the double.
Five refuse for one reason -- their device declares no `serial`, so every landing scoped
to a single physical token has nothing to scope to:

- `landing-age.nix`
- `landing-pgp.nix`
- `pgp-certified-by-generate-on-card-encrypt.nix`
- `pgp-hardware-primary.nix`
- `pgp-on-card-keyset.nix`

Adding `serial = "12345678"` (the double's own) to each is a one-line change per fixture
and costs their evaluation coverage nothing. Do that, unless a fixture's whole point is
the absent serial -- in which case say so in the fixture itself.

The sixth, `full.nix`, names the `qrencode` mechanism, which is published but
unimplemented. It stays evaluation-only until that lands, and should say so.

> [!NOTE]
> `dangling-meta-recovery`, `devices-provisioned`, `hardware-with-no-landing`, `landings`,
> `landing-ssh`, `pgp-offline-subkey`, `protocol-v0.1.0`, `settings-diagnostics`,
> `skeleton`, and `ssh-breakglass` all apply clean today. Treat any new failure among
> them as a regression, not a fixture problem.

# Tasks
- [ ] Give each of the five landing fixtures a `serial`, or a comment saying why not
- [ ] Mark `full.nix` evaluation-only, naming the mechanism it waits on
- [ ] Re-run `schema-simulated` across the whole corpus and record the pass list
