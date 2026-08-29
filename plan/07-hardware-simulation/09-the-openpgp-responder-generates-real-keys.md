---
tags:
  - type/plan/task
  - scope/pgp
status: todo
---

Close the OpenPGP responder's GENERATE gap:
`hardware-double/responder/openpgp.py`'s `_generate_asymmetric_key_pair` sets `subkeys[slot]
= True` and returns an empty placeholder `7F 49 00` -- no real keypair, and no algorithm
attribute DOs (GET/PUT DATA tags `C1`/`C2`/`C3` for sig/dec/auth) are modelled at all, so
`oct admin generate` fails outright against the double with `Data not found: Failed to get
algorithm attributes for Signing` before it ever reaches GENERATE. Found while starting
[[plan/12-host-material-rekeying]]'s subkey-certification item (queue item 2, ADR-0030):
there is currently no path to a real OpenPGP certificate out of the double, so certification
code (`sq` binding a subkey to an offline primary) cannot be exercised in simulation at all.

Authorized on the same footing as
[[plan/07-hardware-simulation/08-the-piv-responder-generates-keys]] and its ADRs:
[ADR-0072](../../docs/adr/0072-the-double-implements-p-256-and-never-handles-real-material.md)'s
guardrails (never importable from `src/cryptid/`, docstring warns real material must never
touch this code, keys live only as long as one test) are the decision, not a caveat on it,
and [ADR-0074](../../docs/adr/0074-the-double-may-depend-on-a-real-crypto-library.md) already
lifted the "no new dependency" half for the double specifically. Per the operator (2026-08-29):
the double, and the test suite generally, may depend on real Python packages
(`python3Packages.cryptography` first choice, already vendored for the PIV responder) --
it is `src/cryptid` itself, cryptid's own core, that stays stdlib-only. That is the whole
point of the double: a convincing fake, not an audited-minimal one.

> [!CAUTION]
> This code lives only under `hardware-double/` and is never importable from `src/cryptid/`.
> Its docstring must say plainly that the keys it produces belong to a simulated card that
> exists for the length of one test, and must never be given real key material.

# Tasks
- [ ] Algorithm attribute DOs (`C1` sig, `C2` dec, `C3` auth) -- GET DATA answers what was
      last PUT DATA'd (or a sane curve25519/rsa4096 default), matching
      `OCT_ALGORITHMS`'s two values in `plugin_pgp/constants.py`
      (`ed25519`/`curve25519`, `rsa4096`) since that is the vocabulary `oct admin generate`
      actually sends
- [ ] Real key generation via `cryptography` for at least curve25519 (Ed25519 signing +
      X25519/Cv25519 decryption -- `oct admin generate --algo curve25519` mints both from one
      invocation per slot semantics) -- rsa4096 only if reachable without disproportionate
      effort; flag rather than silently drop if deferred
- [ ] GENERATE ASYMMETRIC KEY PAIR returns a real `7F 49` public-key DO for the generated
      algorithm, not the `7F 49 00` placeholder
- [ ] Generated keys retrievable in a shape `oct admin generate --output` can turn into an
      actual certificate (public key material `sq`/`oct` can serialize), so a certification
      verb has something real to certify
- [ ] The guardrail docstring, in the words ADR-0072 uses
- [ ] Unblocks queue item 2 (subkey certification by the offline primary) in
      `.claude/handoff-sprint.md` -- not a plan task of its own yet; that item's remaining
      scope (`sq key subkey bind`, vault-resident primary's secret reaching `sq`) still needs
      writing up once this lands
