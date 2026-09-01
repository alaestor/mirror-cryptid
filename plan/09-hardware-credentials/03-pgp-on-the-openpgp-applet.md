---
tags:
  - type/plan/task
  - scope/pgp
status: doing
blocked-by:
  - "[[plan/09-hardware-credentials/02-landings-in-schema-and-core]]"
---

Card subkeys on the OpenPGP applet via `oct`, and with them PGP's `proof`, which
[ADR-0030](../../docs/adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md)
has been waiting on since the walking skeleton.

`pgp` is the only credential type in this segment that publishes **both** origin recipes,
because `oct` both generates on-card and imports. The slot is derived from `purpose`
(SIG/DEC/AUT, one-to-one) and there is no `slot` field to declare -- a field there would let
an operator declare a contradiction.

`oct status` is the whole of `probe`'s source and it reads **without a PIN**: per-slot
fingerprint, algorithm, `touch_policy`, `status`, plus the retry counters. A worked example
of its output sits in `__git-ignored-legacy-files/oct-status-example.json`; the applet
responder from [[plan/07-hardware-simulation/05-the-applet-responder]] is what tests drive.

> [!CAUTION]
> `copy-to-card` must not disturb the vault copy. Stage a copy and write that; the
> credential it came from is untouched, exactly as no other generative operation deletes
> vault material. This is also the mechanism for putting one subkey on a second token.

> [!CAUTION]
> `oct admin generate` mints the SIG slot on *every* invocation, unconditionally -- there is
> no flag that skips it, confirmed against `openpgp-card`'s own source, not `--help`. Per
> [ADR-0075](../../docs/adr/0075-certifiedby-is-a-co-residency-claim.md)/[ADR-0076](../../docs/adr/0076-an-on-card-keyset-is-one-certificate.md),
> that SIG slot is the keyset's *certification primary*, not a signing-purpose subkey --
> a `certification`-purpose, `hardware`-exposure credential's own landing is the only one
> that may reach `generate-on-card`'s generative shape, minting DEC/AUT jointly for every
> sibling subkey that names it through `certifiedBy` and is co-resident on the same device.
> A subkey's own landing never mints; it only adopts or drifts against the slot the
> primary's `generate` populated. If that joint call would have to write a slot already
> occupied by unrecorded material, `apply` refuses instead of overwriting it -- the remedy
> is reprovisioning the applet (a declared wipe, ADR-0056), not a confirmation prompt.
> `src/cryptid/plugin_pgp/landing.py`'s module docstring carries the full reasoning.

# Tasks
- [x] Publish `generate-on-card` and `copy-to-card` as recipes in the pgp schema module
- [x] `apply` for a landing's `generate-on-card` recipe: mint the on-card keyset (jointly,
      per the `[!CAUTION]` above), recording only this landing's own slot
- [x] `apply` for a landing's `copy-to-card` recipe: the staged import, not implemented yet
- [ ] Certification of a landed subkey by its `certifiedBy` primary, when that primary is
      *offline* rather than co-resident on the card -- `apply` above stages and discards
      `oct generate`'s own `--output` certificate rather than touching the vault-resident
      primary; ADR-0075/ADR-0076 cover only the co-resident case, so this is real, separate,
      remaining work
- [x] Per-slot touch policy from the landing's `config`, in `oct`'s own vocabulary
- [x] `probe` from `oct status`: `exists`, the landed fingerprint against the credential's
      current generation, and observed touch policy as a `Finding` when it has drifted
- [ ] `proof` for a landing: certification binding checked from the public certificate
      (free), and one touch spent on the per-purpose function check for SIG/DEC -- the
      cheapest proof that discriminates, since ADR-0044's gate makes it run on every
      `apply`. **AUT's functional check is out of scope, deferred by
      [ADR-0077](../../docs/adr/0077-auts-functional-proof-is-deferred-not-built.md):**
      no pinned tool sends `INTERNAL AUTHENTICATE`, so an AUT-purpose landing's `proof`
      checks binding only and reports `constants.AUT_PROOF_UNSUPPORTED` for the
      functional half rather than skipping it silently. Revisit only if there is real
      demand for AUT-purpose landings -- ADR-0077 names driving `gpg-agent
      --enable-ssh-support` for a real SSH handshake as the eventual real fix, not a
      lower-level card command.
- [x] Refuse a generative keyset `apply` when it would write an already-occupied,
      unrecorded slot, per ADR-0076 (retired the old destructive-confirmation path,
      ADR-0062, which no longer applies here -- no subkey landing ever mints)
