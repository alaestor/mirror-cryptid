---
tags:
  - type/plan/task
  - scope/schema
status: todo
blocked-by: []
---

Six of sixteen `tests/schema/valid/` fixtures cannot be applied against the double. Five
refuse for one reason -- their device declares no `serial`, so a landing scoped to a single
physical token has nothing to scope to:

- `landing-age.nix`
- `landing-pgp.nix`
- `pgp-certified-by-generate-on-card-encrypt.nix`
- `pgp-hardware-primary.nix`
- `pgp-on-card-keyset.nix`

Adding `serial = "12345678"` (the double's own) costs their evaluation coverage nothing.

The count understates what is missing. `pgp-on-card-keyset` and `pgp-hardware-primary` are
the `generate-on-card` shapes, and they are the only fixtures that carry that recipe. Its
simulated coverage is currently zero. The protocol fixture reaches the card through
`copy-to-card` for both PGP subkeys, so nothing on the milestone depends on this -- but a
recipe with no end-to-end coverage is a recipe whose first real exercise is somebody's
hardware.

`full.nix` is different: it names the `qrencode` mechanism, which is published but
unimplemented. It stays evaluation-only, and should say so in the fixture rather than
looking like a failure in a sweep.

> [!NOTE]
> Applying clean today: `dangling-meta-recovery`, `devices-provisioned`,
> `hardware-with-no-landing`, `landings`, `landing-ssh`, `pgp-offline-subkey`,
> `protocol-v0.1.0`, `settings-diagnostics`, `skeleton`, `ssh-breakglass`. A new failure
> among these is a regression, not a fixture problem.

# Tasks
- [ ] Give each of the five landing fixtures a `serial`, or a comment saying why not
- [ ] Confirm `generate-on-card` actually applies against the double once they have one --
      it has never run, so treat a refusal here as a finding rather than a fixture bug
- [ ] Mark `full.nix` evaluation-only, naming the mechanism it waits on
