# Principles

Read this first. It constrains every other document, and where a design choice conflicts
with something here, the design choice loses.

## Surface

**Owns:** the legibility constraint, the no-lock-in requirement, anti-cleverness, and the
mechanisms that enforce them.

**Defers:** everything else. This doc is about *how* cryptid may be built, not *what* it
builds.

---

## Why this doc exists

Cryptid was originally written while learning how durable cryptographic identities work —
what files represent what, where they go, what permissions they need, which commands
operate on them. **The scripts were the learning artifact.** Their value was never only
that they ran; it was that they could be *read* to recall how any of it worked, and run
individually when something needed doing by hand.

That property is not incidental and must survive the rewrite. A cryptid that manages
identities correctly but is opaque is a **worse** system than the scripts it replaces,
because the thing it protects is unrecoverable and the operator's understanding is the
last line of defence.

## INVARIANT: no lock-in

> Cryptid must not be required to work with cryptid's state. If cryptid vanished and all
> that remained was the persistent partition and the passphrase, everything must still be
> accessible and workable.

This extends the recovery floor in [threat-model.md](threat-model.md) from *"recoverable"*
to *"workable"* — not merely "the key material can be extracted" but "the ongoing
operations can still be performed by hand."

Concrete consequences:

- **State is plain files with obvious names.** No databases, no binary formats, no
  index that must be parsed to locate anything. A directory listing explains the layout.
- **State is hand-writable.** The legacy behaviour — where you could manually create a
  datetime-versioned file, drop it in the right directory, and the rotate script would
  treat it exactly as if cryptid had produced it — is the standard. Cryptid reads the
  filesystem as it finds it, and produces nothing it could not also consume from a human.
- **No state may exist only inside cryptid's understanding of it.** Anything cryptid knows
  is either visible in the filesystem or observable by probing.
- **Nothing about the format may require cryptid to interpret.** If a file needs a tool to
  make sense of it, that tool is `cat`.

This is a stronger claim than the Nix-independence rule in [tooling.md](tooling.md), and it
subsumes it.

## INVARIANT: legibility over elegance

> Elegance is good. **"Clever" is suspect.** The operator must be able to follow the
> architecture and reverse-engineer the implementation.

Tests to apply to any proposal:

- Can it be explained in one paragraph without diagrams?
- Can someone unfamiliar read the implementation and learn *how the underlying crypto
  tooling works* from it — the way the original scripts taught it?
- If it broke at 3am with a hardware token half-provisioned, could it be diagnosed by
  reading files and running commands by hand?

Things this rules out, specifically:

- Indirection whose only purpose is generality. See the YAGNI warning in
  [plugins.md](plugins.md).
- Implicit or "magic" schema behaviour — anything created that isn't visibly declared.
- Deep dependency graphs. The artifact graph in [artifact-model.md](artifact-model.md) is
  a real risk here: dependency resolution is exactly the sort of machinery that becomes
  opaque. **If the graph cannot be printed on one screen, it is too clever.** Keep it
  shallow and explicit; prefer a boring rule that names its inputs over a resolver that
  infers them.
- Abstractions introduced before the second or third concrete case demands them.

## Mechanism: operations can print their own commands

The single most direct way to preserve "the scripts were documentation":

```
cryptid explain alice/card-sign rotate
```

…prints the rule, its inputs, its outputs, and **the literal commands it would run** —
`sq`, `oct`, `cryptsetup` invocations with real paths and real fingerprints substituted in.
Likewise `cryptid plan --print-commands`.

This is the bridge between the declarative model and the legibility requirement. It means:

- Cryptid can teach the underlying tooling, as the scripts did.
- Any operation can be performed manually by copying the printed commands — the no-lock-in
  invariant becomes *demonstrable* rather than aspirational.
- The documentation cannot drift from the implementation, because it **is** the
  implementation.

The implementation constraint that follows: rules must be expressed such that the command
sequence can be produced without executing it. Straightforward for shell-based plumbing;
it becomes hard the moment a rule contains real control flow, which is a useful pressure
toward keeping rules boring.

## Mechanism: the runbook is a derived artifact

`RECOVERY.md` (see [tooling.md](tooling.md)) should not be hand-maintained prose that
silently drifts. It is a **derived artifact** generated from the actual rule definitions:
the manual procedure for every operation, written into the plaintext portion of the
persistent partition, regenerated whenever the schema changes.

Prose written once and forgotten is how the legacy protocol document and the legacy
scripts drifted apart in the first place.

## Mechanism: plumbing stays directly runnable

The porcelain/plumbing split in [plugins.md](plugins.md) exists partly for composition, but
mostly for this: **every plumbing operation is individually runnable and individually
readable**, exactly as the "lesser" scripts were. Porcelain is a convenience layer over
plumbing that adds no capability of its own.

If a workflow can do something that no sequence of plumbing commands can do, that is a bug.

## What this changes

Two decisions elsewhere are affected, and are noted at their source:

1. **[schema.md](schema.md)** — implicit creation of a break-glass credential from
   `recovery = "breakglass"` is now the *wrong* call. Declare both, link them explicitly.
   Convenient magic is exactly what this doc forbids.
2. **[state.md](state.md)** — the case for the directory-as-record over a journal is
   strengthened from "defer it" to "a journal must never become authoritative", because a
   journal is a format that requires interpretation.
