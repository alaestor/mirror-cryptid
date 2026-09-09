---
tags:
  - type/plan/task
  - scope/schema
status: done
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
> Thirteen of fifteen fixtures now apply. The two that do not are marked evaluation-only
> in a comment at the top of the fixture itself, so a sweep reads as a sweep: `full.nix`
> and `landings.nix`. The sixteenth moved to `refused/`.

# Tasks
- [x] Give each of the five landing fixtures a `serial`, or a comment saying why not
- [x] Confirm `generate-on-card` actually applies against the double once they have one --
      it has never run, so treat a refusal here as a finding rather than a fixture bug
- [x] Mark `full.nix` evaluation-only, naming the mechanism it waits on

# Findings

`landing-age.nix` keeps `pins.pin.prompt = true` where the others generate. The PIV PIN it
needs is asked for by `age-plugin-yubikey`'s own terminal UI, not by cryptid, so a
generated value would authenticate provisioning and then fail every later use.

The same fixture had to move from `touchPolicy = "cached"` to `"always"`: the double's PIV
applet reports firmware 4.0.0 and `cached` needs 4.3. Raising the double's reported version
is a hardware-double decision with its own blast radius, so `cached` has no simulated
coverage today. Carried forward as
[[plan/15-simulation-closes-on-hardware/08-the-double-can-hold-a-cached-touch-policy]].

`pgp-certified-by-generate-on-card-encrypt.nix` was a *schema* finding, not a fixture bug,
and the schema now refuses it. ADR-0075 is right that the binding is legitimate -- an
encryption subkey needs no backsig, so it may name an offline `certifiedBy` primary. It
just cannot exist: only a primary's own `generate-on-card` landing mints a keyset
(ADR-0076), and no primary was landed on that token at all. The refusal is stated in those
terms rather than as co-residency, which is a separate and narrower rule about signing
subkeys, so neither swallows the other. The fixture now lives in `refused/`.

`landings.nix` can never apply: its credential type comes from `tests/schema/test-plugins.nix`.
An earlier note claimed it applied clean, which cannot have been true.

`landing_plan` in the pgp plugin refused a subkey's own `generate-on-card` landing when the
primary's landing was in the same batch. A subkey's landing never mints -- only the
primary's does -- so the branch now consults whether the primary actually mints on that
device before refusing.

The rehearsal's `RECOVERY.md` gate no longer counts lines. Fifty lines only measured how
large the schema happened to be, and a small one-credential schema failed it honestly. It
now asks for every section heading and every applied credential name.
