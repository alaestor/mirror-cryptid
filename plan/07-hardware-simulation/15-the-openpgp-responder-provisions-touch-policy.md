---
tags:
  - type/plan/task
  - scope/pgp
status: todo
blocked-by:
  - "[[plan/07-hardware-simulation/11-the-openpgp-responder-answers-get-data-readback]]"
---

Close the OpenPGP responder's touch-policy gap, found live-fire while chasing
[[plan/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness]]'s
`conformance-simulated` results: `nix run .#conformance-simulated -- tests/conformance/
pgp-landing.json` fails `apply` with `Error: UnsupportedFeature("User Interaction Flag not
available")` the moment `plugin_pgp.landing.touch_command` runs `oct admin touch --key SIG
--policy Off` against the double, and `export` fails downstream of that (nothing was ever
committed to export). `hardware-double/responder/openpgp.py` implements no User
Interaction Flag (UIF) state at all -- not a bug in the plugin (task
[[plan/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness|08]]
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
- [ ] Trace real `oct admin touch --key SLOT --policy POLICY` against an unpatched
      double, APDU by APDU, to find the actual tag(s), PW3 gating, and response shape --
      do not assume the bullets above are exactly right
- [ ] Set the Extended Capabilities (`'C0'`) UIF-support bit so `oct` stops refusing
      `admin touch` outright with `UnsupportedFeature`
- [ ] Model the per-slot UIF DO(s) as inert state: `PUT DATA` stores a policy value,
      `GET DATA`/`oct status` reads it back faithfully -- never gates any operation on it
- [ ] Confirm `oct`'s own touch-policy vocabulary (`Off`/`On`/`Fixed`/`Cached`/
      `Cached-Fixed` or whatever it actually enumerates) round-trips faithfully, including
      whatever policy value(s) `plugin_pgp`'s own fixtures/schema actually exercise
      (`modules/plugins/_schema/pgp.nix`'s `touchPolicy` enum)
- [ ] Module docstring's GET DATA/PUT DATA bullets and any new tag constants documented
      the way `_TAG_METADATA`'s own comment is, including the empirical trace this task's
      own bullets above ask for
- [ ] Unit tests for the UIF DO(s), the Extended Capabilities bit, and PW3 gating
- [ ] Real end-to-end check, empirically, through `hardware-double-harness`/
      `hardware-double-reader` and real (unpatched) `oct admin touch`, then `oct status`
      reporting the policy back
- [ ] Re-run `nix run .#conformance-simulated -- tests/conformance/pgp-landing.json` and
      confirm it reaches fully conformant (mirroring what
      [[plan/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness]]
      already got `age-landing.json` to) -- `checks.conformance` itself stays fake-tier
      only and does not need touching
