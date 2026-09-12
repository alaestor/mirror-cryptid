---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: done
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
- [x] Publish `mechanisms.pgp-certify` in `modules/plugins/_schema/pgp.nix`, with `material`
      (the certified primary) and `certifier` (the primary making the statement), and both
      named in `references` so core folds them into the dependency graph
- [x] Add mechanism-name dispatch in `plugin_pgp`, so `pgp-revoke` and `pgp-certify` are
      siblings rather than one being the implicit default
- [x] Implement `plan`/`apply`/`probe`/`export`/`recover` for `pgp-certify` over
      `sq pki vouch`
- [x] Make the proof read the certification back and check the binding, not the exit code
- [x] Refuse a `pgp-certify` whose `certifier` is not a `certification`-purpose credential,
      with a message naming what was found instead
- [x] Decide and record what happens when `material` names a credential that is also
      `certifiedBy` something -- certifying a subkey is a different statement and probably a
      refusal
- [x] Conformance fixture, alongside `tests/conformance/pgp-revoke.json`
- [x] Add the `pgp-certify` output to `tests/schema/valid/pgp-agent-identity.nix`, which
      omits it today only because the mechanism does not exist yet

# How it came out

**The proof is an authentication, not a listing.** `sq pki vouch add` exiting zero says
nothing about the file it wrote, and neither does reading the certification back: `sq pki
vouch list` exits zero on a certificate carrying no certifications at all, and `sq inspect
--certifications` prints them under the caveat "Certifications have NOT been verified!".
So proof builds a keyring holding nothing but the certifier's certificate and the
certification, then runs `sq pki authenticate` with the certifier as the sole trust root.
That fails unless a verifiable path exists from that root to that user ID, which is the
statement the artifact exists to make. The test pinning it swaps the delegate's own
certificate in for the certification: same fingerprint, same user ID, same armor, differing
only by the missing signature.

**Certifying a subkey is refused**, as expected -- a subkey carries no user IDs of its own,
so there is no binding to make a statement about. Certifying a primary with *itself* is
refused too, for the same reason at a different angle: every certificate already self-signs
its own user IDs. Both live in `modules/plugins/_schema/pgp.nix` as evaluation-time
assertions with `refused/` fixtures, and again in the plugin, which is handed JSON it did
not evaluate and so forms its own judgment.

**`pgp-revoke` moved out of `mechanism.py`.** That module is now dispatch only; the shared
generation and input-recording plumbing is `outputs.py`, and each mechanism owns its own
`sq` invocations and its own idea of proof. Worth knowing if you add a third: a mechanism's
`plan` and `probe` both have to answer with the vault shut, so they read generations
through `Home.prospective`, never `Home.artifact`, which refuses a `secret` path there is
nowhere to write to.
