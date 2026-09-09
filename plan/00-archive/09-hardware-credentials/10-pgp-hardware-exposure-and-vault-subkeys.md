---
tags:
  - type/plan/task
  - scope/pgp
  - scope/schema
status: done
---

Widen `pgp`'s scope to what [ADR-0070](../../docs/adr/0070-pgp-accepts-hardware-exposure-for-a-primary-and-the-sig-collision-is-unrepresentable.md)
decided: a `hardware`-exposure certification primary, and `offline`-minted sign / encrypt /
authenticate subkeys. The second half is what finally gives `copy-to-card` material to
stage -- the recipe is published today and unimplementable, because `plugin_pgp/scope.py`
refuses every credential that could produce a vault-resident subkey.

The design is settled; this implements it.

> [!CAUTION]
> The SIG-slot collision is an **evaluation-time** refusal, not a `destructive` report.
> `oct admin generate` mints SIG unconditionally on every invocation, so generating a DEC
> subkey onto a card holding the primary destroys the sole certifier as a side effect. That
> is not a step an operator should be offered a chance to confirm. It belongs beside the
> at-most-one-`generate-on-card`-per-credential refusal `02` already implements.

# Tasks
- [x] `scope.py`: accept `hardware` exposure; accept sign/encrypt/auth `purpose` for a
      subkey; keep refusing a primary that is not certification-only -- widened
      `check_scope` to branch on `purpose`: a `certification` primary now accepts `offline`
      or `hardware` (the latter mints nothing here at all; `plan`/`apply` report no action,
      since the material comes only from a landing's `oct admin generate`); a
      sign/encrypt/authenticate subkey accepts `offline` only and requires `certifiedBy`.
- [x] `mint.py`: mint an `offline` subkey under a named certification primary
      (`config.certifiedBy`), vault-resident, so `copy-to-card` has a secret to stage --
      `mint_subkey`/`primary_key`/`mint_subkey_commands`, `sq key subkey add` onto the
      primary's own current secret key, verified empirically against a real `sq` (adding a
      subkey, then stripping to a certificate, round-trips the primary's own fingerprint).
- [x] Evaluation-time refusal: a primary landing and a `sign`-purpose landing on the same
      device, with the remedy named in the message -- `modules/plugins/_schema/pgp.nix`'s
      `schema` module, reading `landingsByCredential` to find the collision and naming both
      credentials plus the remedy (land elsewhere, or don't land the primary there).
- [x] `verify` finding for a sole certifier -- a `hardware` credential whose only copy is on
      one token -- named `sole-certifier`, levelled by the operator
      ([[plan/00-archive/09-hardware-credentials/12-the-settings-block-and-named-diagnostics]]).
      `plugin_pgp/verbs.py`'s `sole_certifier`, a WARNING when a `hardware`-exposure
      primary lands on zero or one device.
- [x] Fixtures: a `hardware` primary accepted; the SIG collision refused; an `offline`
      subkey under a primary accepted -- `tests/schema/valid/pgp-hardware-primary.nix`,
      `tests/schema/refused/pgp-sig-slot-collision.nix`,
      `tests/schema/valid/pgp-offline-subkey.nix`; 8 new Python unit tests in
      `tests/test_plugin_pgp.py` (`Subkey`, `HardwarePrimary`) against a real `sq`.
