---
tags:
  - type/plan/task
  - scope/pgp
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/11-the-openpgp-responder-answers-get-data-readback]]"
---

Close the OpenPGP responder's touch-policy gap, found live-fire while chasing
[[plan/00-archive/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness]]'s
`conformance-simulated` results: `nix run .#conformance-simulated -- tests/conformance/
pgp-landing.json` fails `apply` with `Error: UnsupportedFeature("User Interaction Flag not
available")` the moment `plugin_pgp.landing.touch_command` runs `oct admin touch --key SIG
--policy Off` against the double, and `export` fails downstream of that (nothing was ever
committed to export). `hardware-double/responder/openpgp.py` implements no User
Interaction Flag (UIF) state at all -- not a bug in the plugin (task
[[plan/00-archive/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness|08]]
confirmed `touch_command` itself is correct, ADR-0066), just a responder gap nothing has
closed yet.

**This is narrower than the touch gap `01-grilling-hardware-test-doubles.md` already
accepted.** That grilling settled that touch *enforcement* -- gating a `PSO`/`sign`/
`decrypt` operation on an actual physical touch event -- cannot be simulated by the applet
route (no Java Card API reaches GPIO, and even a bespoke fake would only prove our own
code sequences, not that real silicon enforces anything). That verdict stands and this
task does not reopen it.

What this task is instead: the UIF byte is card **state**, set by `PUT DATA` and read back
by `GET DATA`/`oct status`, no different in kind from the fingerprint/generation-time DOs
task 11 already modelled. Nothing in `plugin_pgp` or the conformance harness ever checks
that touch was *actually* required mid-operation -- `plan`/`apply`/`proof` only check that
the policy was *set* and *reads back* correctly. Provisioning and enforcement are separate
claims, and only the first is in this task's scope: model the UIF byte as inert state,
never make `PSO`/`GENERATE ASYMMETRIC KEY PAIR` P1 `'81'` (task 11) actually gate on it.

**Likely shape, unconfirmed against source or a live trace** (per this segment's own
convention -- verify by tracing real `oct admin touch`/`oct status` APDUs against the
double, the way tasks 09-11 did, not by spec section numbers alone):

- OpenPGP card application spec v3.x names per-key UIF DOs -- `'D6'` (SIG), `'D7'` (DEC),
  `'D8'` (AUT) -- each a 2-byte value: a policy byte (`00` Off, `01` On, `02` Fixed, and
  vendor extensions like YubiKey's `20`/`21`/`22`/`23` Cached/Cached-Fixed variants
  `oct`'s own `TouchPolicy` enum names) plus a feature-support byte. `oct admin touch`
  almost certainly `PUT DATA`s the relevant tag after a PW3 `VERIFY`, matching
  `generate_command`'s/`import_command`'s/`touch_command`'s own `--admin-pin` placement
  (`plugin_pgp/landing.py`).
- The "not available" error means `openpgp-card-tools` reads Extended Capabilities
  (`'C0'`, already modelled -- see `_TAG_EXTENDED_CAPABILITIES`) and refuses outright when
  the UIF-support bit there is unset, before ever sending `PUT DATA` -- confirm which byte/
  bit against `openpgp-card-0.7.0/src/ocard/`'s own `ExtendedCapabilities` parse (the
  crate task 11 already pinned the version of), the same way task 11 pinned `keys.rs`.
- `oct status`/`oct admin touch --key SLOT` (read-back path, if `oct` offers one) likely
  read the UIF DOs back nested under `'6E'` Application Related Data, matching how `'C5'`/
  `'CD'` compose there today (`_get_data`'s `00 6E` branch) rather than as a standalone
  `GET DATA` -- confirm the same way task 11 found fingerprints/generation-times were
  nested, not standalone.

# Tasks
- [x] Trace real `oct admin touch --key SLOT --policy POLICY` against an unpatched
      double, APDU by APDU, to find the actual tag(s), PW3 gating, and response shape --
      do not assume the bullets above are exactly right. **Found wrong**: there is no
      Extended Capabilities gating bit at all -- `Card::set_touch_policy`
      (`openpgp-card-0.7.0/src/lib.rs`) refuses with `UnsupportedFeature` whenever a
      *read* of the slot's own UIF tag (`'D6'`/`'D7'`/`'D8'`, confirmed against
      `ocard/tags.rs`) comes back absent from Application Related Data's own tree
      (`ocard/data.rs`'s `uif_pso_cds`/`uif_pso_dec`/`uif_pso_aut`) -- presence, not a
      flag, is what gates it. The trace also found a standalone `GET DATA '00 F9'`
      (`Tags::KdfDo`, unrelated to touch) immediately before the PW3 VERIFY.
- [x] ~~Set the Extended Capabilities (`'C0'`) UIF-support bit~~ -- superseded by the
      finding above; no such bit exists on this path
- [x] Model the per-slot UIF DO(s) as inert state: `PUT DATA` stores a policy value,
      `GET DATA`/`oct status` reads it back faithfully -- never gates any operation on it
- [x] Confirm `oct`'s own touch-policy vocabulary round-trips faithfully -- `oct`'s CLI
      enum is `Off`/`On`/`Fixed`/`Cached`, matching `modules/plugins/_schema/pgp.nix`'s
      `touchPolicy` enum exactly (`CachedFixed` exists in the crate but not `oct`'s own
      CLI or this schema); confirmed `Off`/`On`/`Fixed` round-trip live through
      `hardware-double-reader` against a real `oct admin touch`/`oct status -v`
- [x] Module docstring's GET DATA/PUT DATA bullets and any new tag constants documented
      the way `_TAG_METADATA`'s own comment is, including the empirical trace this task's
      own bullets above ask for
- [x] Unit tests for the UIF DO(s) (`OpenPGPTouchPolicy`, `tests/
      test_hardware_double_responder.py`) and PW3 gating
- [x] Real end-to-end check, empirically, through `hardware-double-harness`/
      `hardware-double-reader` and real (unpatched) `oct admin touch`, then `oct status`
      reporting the policy back -- confirmed nested under one `hardware-double-reader`
      invocation (state does not survive across separate invocations, only across
      commands within one)
- [x] Re-run `nix run .#conformance-simulated -- tests/conformance/pgp-landing.json` and
      confirm it reaches fully conformant (mirroring what
      [[plan/00-archive/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness]]
      already got `age-landing.json` to) -- `checks.conformance` itself stays fake-tier
      only and does not need touching. **9/9, zero skips**, but only after a second,
      downstream fix this task's own scope had to widen to reach: `apply`'s "generate"
      shape discarded `oct admin generate --output`'s own certificate
      (`output.unlink(missing_ok=True)`) rather than persisting it as the landing's
      `cert.pgp` -- the exact `recipient.txt` bug
      [[plan/00-archive/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness]]
      already found and fixed for `plugin_age` (`8ba0930`), un-diagnosable for `plugin_pgp`
      until this task's own touch-policy fix let `apply` run to completion for the first
      time. `export` is touchless (ADR-0049's ceiling) and has no PIN to spend
      reconstructing a certificate live the way `landing_proof`'s own `oct pubkey`
      readback does, so a persisted file is the only way it can ever answer
      (`src/cryptid/plugin_pgp/landing.py`).
