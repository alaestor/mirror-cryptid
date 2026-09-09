---
tags:
  - type/plan/task
  - scope/age
status: done
blocked-by:
  - "[[plan/05-age-and-joint-operations/03-the-proof-verb]]"
---

The second credential plugin. Software-only, `encryption` purpose only, packaged as its own
plugin package exactly as `pgp` is
([ADR-0041](../../docs/adr/0041-a-plugin-is-a-package-carrying-both-halves.md)).

Write it as concretely as `plugin_pgp.py` was written. Two plugins is not three, and
`docs/plugins.md`'s YAGNI warning puts contract extraction at
[[plan/00-archive/06-ssh-and-the-plugin-contract]]. Duplication between the two is the evidence that
segment is meant to argue from, so leave it standing and do not reach for a shared helper.

## What age is, mechanically

Pinned `age` is 1.3.1, so native post-quantum and `age-inspect` are both available.

- The **recipient** is public, the **identity** is secret, both Bech32 text. Files:
  `recipient.txt` under `public`, `identity.txt` under `secret`.
- The algorithm is intrinsic to the keypair and legible from the recipient's prefix:
  `age1…` is `x25519`, `age1pq1…` is `mlkem768x25519`. So `probe` observes the algorithm
  from a public file with the vault shut, where `pgp` had to read `sq`'s prose.
- `config.algorithm` is `types.enum [ "x25519" "mlkem768x25519" ]` rather than the free
  string `pgp` uses. The values belong to the age format, not to us. Hardware recipients
  (`p256tag`, `age1yubikey1…`) join the enum in [[plan/00-archive/09-hardware-credentials]].

> [!CAUTION]
> A `hardware`-exposure age credential is refused loudly, naming `age-plugin-yubikey` and
> [[plan/00-archive/09-hardware-credentials]], the way `plugin_pgp.check_scope()` refuses what it
> cannot do. Do not half-implement PIV.

`proof` for a lone age credential is a self round trip: encrypt fresh random bytes to its
own recipient, decrypt with its own identity, compare. That is meaningful — it proves the
minted material works — and it is what makes `apply`'s gate real. The *joint* proof belongs
to the group and lands in the next task.

The payload is random per invocation, held in memory, piped. No file. See
[plugins.md](../../docs/plugins.md#where-the-plaintext-goes).

# Tasks
- [x] `modules/plugins/_schema/age.nix`: `purposes = [ "encryption" ]`, the `algorithm`
      enum, no `references`
- [x] `modules/plugins/age.nix` and the package, mirroring the `pgp` pair
- [x] `src/cryptid/plugin_age.py`: `describe`, `plan`, `apply`, `probe`, `proof`, `export`,
      `recover`
- [x] `apply` proof-gates its own commit, inside the `generations.stage()` window, and
      counts proof in its `plan`'s `requires:`
- [x] `probe` returns the algorithm read off the recipient prefix, and a `Finding` when the
      vault is open and `identity.txt` is absent
- [x] `recover` steps: what `identity.txt` is, and the literal `age -d -i` that reads it
- [x] `selftest` gains the `age` checks that make prefix-reading load-bearing rather than
      incidental ([ADR-0018](../../docs/adr/0018-selftest-gates-generative-apply-and-is-a-flake-check.md))
- [x] Refusal fixtures: a `hardware` age credential, a `signing` age credential, an
      algorithm outside the enum
- [x] Tests: mint, probe, self round trip, a failed proof leaves zero trace
