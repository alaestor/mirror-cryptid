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

      **Binding check has a live source, confirmed empirically -- not a persisted
      artifact.** The question this bullet raised while scoping it (what does "checked
      from the public certificate" read, when `generate`'s own `--output` is staged and
      immediately `unlink`ed, and a `hardware`-exposure credential wears no vault artifact
      of its own to persist one in instead?) is answered by `oct pubkey --card <ident>
      --user-pin <file> --userid <uid>`: a real subcommand (`oct --help` lists it
      alongside `admin`/`status`/`sign`/`decrypt`, distinct from the `admin generate`/
      `admin import` surface this module already drives), confirmed against the hardware
      double to reconstruct the certificate live from whatever key material is already on
      the card -- same fingerprints as the original `generate --output`, and a freshly
      produced, individually valid self-signature over the primary UID and each subkey
      binding every time it's called (`gpg --check-sigs`: 3 good signatures, twice,
      against two independently reconstructed certificates). It needs the User PIN, not
      the Admin PIN, and touches nothing (`oct admin`'s own subcommand list has no export;
      `pubkey` is a sibling of `admin`, not under it). This means binding is exactly one
      more live read alongside `oct status`, for every shape (`generate`/`copy-to-card`/
      adopted-unrecorded alike) — no certificate needs persisting anywhere, matching this
      module's own "never persist what `oct` can re-derive live" idiom (`oct status`
      already does this for fingerprint/algorithm/touch_policy). `sq` itself has no card
      access at all (`sq key`/`sq cert` are keystore/certstore-only, confirmed against
      `sq key --help`) and `gpg-agent`/`scdaemon` are not a pinned dependency of this
      project, so `oct pubkey` is the only, and sufficient, path — reaching for either of
      those would have reopened the toolchain question ADR-0077 already deferred once, for
      no reason, since `oct` already covers it. Two things this confirmation didn't reach
      that still need checking while implementing: whether the plugin's own binding check
      goes through `sq` (its pinned verification tool elsewhere) or needs its own
      judgment, since `sq`'s signature-validity reporting for this shape hasn't been
      checked yet (only `gpg --check-sigs` was, as an external sanity check, not as
      project tooling); and whether `oct pubkey --userid` wants every one of a keyset's
      declared `userids` or just one, since only one was tried.

- [ ] `proof` implementation, in order, once the above is read:
  - [ ] `landing_proof(request)` in `landing.py`: binding via live `oct pubkey` (above),
        certification-purpose landings get a functional check via `oct sign detached`
        (SIG) or `oct decrypt` (DEC) over throwaway material verified against the
        reconstructed certificate; `authentication`-purpose landings report binding only
        plus `constants.AUT_PROOF_UNSUPPORTED`, never a silent skip
  - [ ] `verbs.proof` dispatches `target["kind"] == "landings"` to `landing_proof` instead
        of the unconditional `not-applicable` its own docstring already flags as stale
  - [ ] `landing_apply`'s `generate`/`import` shapes call this proof internally, inside
        the same `generations.stage()` block, before `staged.commit()` (ADR-0011/
        ADR-0044's "generate, prove, then commit" gate) -- the `adopt` shape already
        touches nothing generative, so ADR-0044's gate does not apply to it the same way,
        but `probe`/`proof` should still be able to report what binding an adopted key
        actually has
  - [ ] `landing_plan`'s `requires` grows the proof's own PIN touch (User PIN, for
        `oct pubkey` and the SIG/DEC functional check) per ADR-0044's "plan must count
        proof's touches itself" rule
  - [ ] Tests: unit tests mocking `oct`, and at least one real pass against the hardware
        double exercising `oct pubkey` for real, not only mocked, since this bullet's own
        history is two prior sessions leaving `proof` unstarted without ever having
        checked whether the tool it would need even exists
- [x] Refuse a generative keyset `apply` when it would write an already-occupied,
      unrecorded slot, per ADR-0076 (retired the old destructive-confirmation path,
      ADR-0062, which no longer applies here -- no subkey landing ever mints)
