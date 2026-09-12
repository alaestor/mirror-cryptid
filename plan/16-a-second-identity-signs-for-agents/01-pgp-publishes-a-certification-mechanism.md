---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: todo
blocked-by: []
---

The delegation has to be publicly verifiable, which means an artifact: a certification made
by one primary over another primary's user ID. `sq pki vouch` makes exactly this signature,
so the tooling needs nothing new on the system side.

This is the one genuinely new capability the segment needs. Everything else in
`tests/schema/valid/pgp-agent-identity.nix` already evaluates.

> [!NOTE]
> `mechanism.py` is written for exactly one mechanism today -- its module docstring says
> "`pgp-revoke`: pre-generating a certification primary's revocation", and `verbs.py`
> routes every mechanism verb straight into it with no dispatch on the mechanism name. A
> second mechanism means introducing that dispatch. Keep the split honest: the shared part
> is generation staging and proof plumbing, the per-mechanism part is the `sq` invocation
> and what counts as proof.

The proof is the part worth designing carefully rather than reaching for the easy version.
A certification is proved by reading it back and confirming it binds the expected user ID to
the expected certifier fingerprint -- not merely by `sq` exiting zero, which would pass
against an empty file.

# Tasks
- [ ] Publish `mechanisms.pgp-certify` in `modules/plugins/_schema/pgp.nix`, with `material`
      (the certified primary) and `certifier` (the primary making the statement), and both
      named in `references` so core folds them into the dependency graph
- [ ] Add mechanism-name dispatch in `plugin_pgp`, so `pgp-revoke` and `pgp-certify` are
      siblings rather than one being the implicit default
- [ ] Implement `plan`/`apply`/`probe`/`export`/`recover` for `pgp-certify` over
      `sq pki vouch`
- [ ] Make the proof read the certification back and check the binding, not the exit code
- [ ] Refuse a `pgp-certify` whose `certifier` is not a `certification`-purpose credential,
      with a message naming what was found instead
- [ ] Decide and record what happens when `material` names a credential that is also
      `certifiedBy` something -- certifying a subkey is a different statement and probably a
      refusal
- [ ] Conformance fixture, alongside `tests/conformance/pgp-revoke.json`
- [ ] Add the `pgp-certify` output to `tests/schema/valid/pgp-agent-identity.nix`, which
      omits it today only because the mechanism does not exist yet
