---
tags:
  - type/plan/task
  - scope/yubikey
  - scope/nix
status: done
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation/01-grilling-hardware-test-doubles]]"
---

Tier one of [[docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary|ADR-0052]]:
a recording stand-in for each pinned hardware tool, proving claims about *cryptid* at the
process boundary. Hermetic, no daemon, no JVM, so it gates `nix flake check` the way the
rest of the suite does.

`tests/fakes.py` is the precedent and most of the technique: a real executable on `$PATH`
under the tool's own name, logging what it was handed. What changes is the boundary --
there it stands in for a plugin, here for `ykman`, `oct`, and `age-plugin-yubikey`.

> [!CAUTION]
> Nothing in `src/` may learn that stand-ins exist. Substitution is composing `$PATH`, and
> that is the harness's job, per
> [[docs/adr/0053-a-double-is-substituted-outside-cryptids-code|ADR-0053]]. A flag, an
> environment variable, or a schema field that selects a double is a way to forge
> provisioning state.

The `ykman` stand-in is scoped to what no open applet implements: retry counters,
`config usb`/`config nfc`, `piv reset`, `fido reset`, serial enumeration, attestation. The
legacy `yubi-reset` is the starting corpus for its invocation shapes -- and the specimen of
the regression the secret scan exists to catch, since it passes every PIN on argv.

# Tasks
- [x] Recording stand-in harness: an executable on `$PATH` under a pinned tool's name,
      logging argv, environment, and every descriptor it was handed
- [x] The general secret scan: fail if any secret the fixture minted appears in argv, in
      the environment, or on disk, for **any** invocation -- not per-test assertions
- [x] Stand-ins for `ykman` (scoped to the proprietary residue), `oct`, and
      `age-plugin-yubikey`
- [x] Tests for the claims: invocations well-formed for the pinned version, provisioning
      idempotent and correctly ordered, refusal when a token is absent or is the wrong
      serial, secret material by descriptor only
- [x] Wire into `nix flake check` as an ordinary unit-test check
- [x] Claims about provisioning specifically -- `provision.py`'s real argv-building
      (reset-then-set, rotation against the value in force) is exercised against the
      stand-ins directly; `age-plugin-yubikey` has no caller yet (plan/09 is still a
      grilling), so its stand-in proves only its own fidelity to the pinned CLI shape
      until something calls it.

# Outcome

`tests/hardware_fakes.py` (the harness -- `HardwareDoubles`, real executables on `$PATH`
under `ykman`/`oct`/`age-plugin-yubikey`, state and log shared across one test's
invocations) and `tests/test_hardware_fakes.py` (11 tests). Driven directly against
`plugin_yubikey.provision`'s real `commands`/`rotation_commands`/`resolve_identifier`, so
the claims are about the actual subprocess plumbing in `tool.py`, not a restatement of it.
Discovered automatically by `checks.unit`'s `unittest discover`, so no `checks.nix` change
was needed to gate it.
