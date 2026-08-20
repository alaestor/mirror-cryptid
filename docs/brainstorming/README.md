# Cryptid Design Docs

Working design notes for turning **cryptid** from a collection of shell scripts into an
application: a declarative manager and maintainer of cryptographic identities.

These are *brainstorming artifacts*, not specifications. Nothing here is implemented.
Where a decision is unsettled it is marked **OPEN**.

## Reading order

0. [principles.md](principles.md) — **read first**: legibility, no lock-in, anti-cleverness
1. [threat-model.md](threat-model.md) — what we're defending, what we've given up on
2. [protocol.md](protocol.md) — which credentials exist and why (human-facing policy)
3. [artifact-model.md](artifact-model.md) — the conceptual core: artifacts, rules, groups
4. [schema.md](schema.md) — the declaration language and its UX
5. [state.md](state.md) — on-disk layout, the vault, record keeping
6. [plugins.md](plugins.md) — how mechanisms plug in
7. [tooling.md](tooling.md) — sq/oct/cryptsetup, the Nix boundary

## Surface map

Each doc opens with a **Surface** section stating what it owns and what it defers.
This exists so that separate work on separate docs doesn't collide.

| Doc | Owns |
|---|---|
| `principles.md` | How cryptid may be built: legibility, no lock-in, anti-cleverness |
| `threat-model.md` | Assets, adversaries, accepted risks, recovery invariant, classification vocabulary |
| `protocol.md` | Credential policy: what keys exist, where they live, rotation cadence |
| `artifact-model.md` | Semantics: artifacts, derived vs generative, generations, groups, rules |
| `schema.md` | Concrete syntax and declaration UX |
| `state.md` | Filesystem layout, vault backend, versioning and record keeping |
| `plugins.md` | Plugin kinds, contract, interaction requirements |
| `tooling.md` | Tool selection, pinning, Nix's role, recovery without Nix |

## Background

Historically "cryptid" named three things: a protocol (`cryptid-protocol.md`), a set of
scripts, and a bootable offline live-USB host. The scripts are being replaced by an
application; the host becomes a downstream consumer of it.

Legacy material lives in `__git-ignored-legacy-files/` (untracked).

## Conventions

- **OPEN** — an unresolved question. Should be resolved before implementation.
- **INVARIANT** — a property the system must never violate. Changing one is a redesign.
- **RISK** — a knowingly accepted weakness. Recorded so it isn't mistaken for an oversight.
