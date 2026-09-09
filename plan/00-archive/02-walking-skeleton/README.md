---
tags:
  - type/plan/segment
  - scope/core
  - scope/nix
blocked-by:
  - "[[plan/01-grilling/README]]"
---

Build the first vertical slice of cryptid: enough of the flake, schema, state store,
vault, and dispatcher that one real credential can be minted, recorded, and re-verified
end to end. Deliberately narrow — the point is to have something that *runs* before
anything is generalized.

## Done looks like

A fresh app home directory, a schema declaring a single offline PGP primary, and:

```
cryptid vault init
cryptid plan  alice/primary
cryptid apply alice/primary
cryptid verify
cryptid explain alice/primary
```

…mints a certify-only primary key as generation `@1` inside a LUKS container, writes its
pre-generated revocation certificate to the plaintext half, reports a clean three-way
diff, regenerates `RECOVERY.md` describing how to do the same thing by hand with `sq`,
and passes `nix flake check`.

## Deliberately out of scope

**All hardware.** No `yubikey` device plugin, no device secrets, no touch budgets or
batched touch announcement, no `card-present` requirement satisfaction. The PGP primary
is `offline` by protocol — it never leaves the vault — so it exercises the generative
path, atomic commit, and generation versioning without a token in the loop. Hardware is
the next segment, and it is the right second case precisely because it stresses
`requires:` resolution rather than re-treading the graph.

**`proof`.** PGP does have a joint operation worth proving — a primary certifying its
subkeys, and each subkey performing its declared purpose
([ADR-0030](../../docs/adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md))
— but this segment's scope is a lone certify-only primary, which has no pairing of its own
to check, and core has no aggregation to do over a one-node graph. So the PGP plugin
implements nothing here yet. `proof`'s machinery arrives with `age`, the credential type
that actually motivated it, and PGP's own lands with the card subkeys of the hardware
segment.

**Groups, merged outputs, and mechanism plugins.** A single credential has nothing to
merge with. `recipients.txt`, `authorized_keys`, QR codes, and paperkey all wait for a
second credential to exist.

**Everything in [unplanned-feature-ideas.md](../../docs/unplanned-feature-ideas.md).**
Checked during the synthesis pass; none of it is load-bearing for this slice. Two
touch it and are resolved rather than adopted: `01-flake-and-devshell` records that the
datetime-suffix scheme (not git) is the versioning mechanism being built, and
`03-schema-core` records why `extension.<name>` is currently *refused* rather than merely
unbuilt.

## Decisions the tasks must not relitigate

Everything in `docs/` is settled and is the source of truth;
`docs/brainstorming/` is frozen historical record and is never the basis for
implementation. In particular:

- Schema is Nix, evaluated for refusal, not codegen —
  [ADR-0012](../../docs/adr/0012-schema-is-a-nix-module-system-with-a-shared-base.md),
  [ADR-0013](../../docs/adr/0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md).
- Core and first-party plugins are Python, standard library only —
  [ADR-0020](../../docs/adr/0020-core-and-first-party-plugins-are-python.md).
- Plugins speak JSON on stdio —
  [ADR-0021](../../docs/adr/0021-plugin-wire-format-is-json-on-stdio.md).
- `type` and `vault.provider` enums derive from build composition —
  [ADR-0022](../../docs/adr/0022-composed-plugin-set-derives-the-type-enum.md),
  [ADR-0016](../../docs/adr/0016-vault-provider-enum-derived-from-build-composition.md).
- Generative work commits atomically —
  [ADR-0011](../../docs/adr/0011-irreversible-operations-commit-atomically.md).
- `selftest` gates generative `apply` —
  [ADR-0018](../../docs/adr/0018-selftest-gates-generative-apply-and-is-a-flake-check.md).

## The road after this

Not tasks, and not designed. Recorded so the ordering argument isn't re-derived later:

1. **Hardware.** `yubikey` device plugin, device secrets, PGP card subkeys, `requires:`
   satisfaction against a real token, touch batching and the "touch 3 of 7" drumbeat.
2. **Coverage.** `age` (and with it `proof`, groups, `policy.mutually-encryptable`, the
   merged recipients file), then `ssh`. Extract the plugin contract only where the third
   one fights the shape, per [plugins.md](../../docs/plugins.md)'s YAGNI warning — and
   write it up then, as the conformance harness `plan/README.md` describes.
3. **Cutover.** Host signing subkeys, the mechanism plugins, garbage collection's command
   surface, and retiring the legacy script catalog against the migration table in
   [tooling.md](../../docs/tooling.md#migrating-the-legacy-scripts).

> [!NOTE]
> Carried from [[plan/01-grilling/README]]: the top-level usage guide advertising
> cryptid's strengths and weaknesses up front. Written in
> [[plan/00-archive/09-hardware-credentials/07-the-usage-guide]] as
> [docs/usage-guide.md](../../docs/usage-guide.md), once hardware credentials gave it a
> real operating environment to describe. Not part of this segment.

# Associated Tasks

%% LANDMARK %%
