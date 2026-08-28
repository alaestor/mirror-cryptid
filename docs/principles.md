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
> that remained was the app home directory and the passphrase, everything must still be
> accessible and workable.

This extends the recovery floor in [threat-model.md](threat-model.md) from *"recoverable"*
to *"workable"* — not merely "the key material can be extracted" but "the ongoing
operations can still be performed by hand."

This binds **cryptid's own bookkeeping** — the state it introduces: declarations, indices,
records. It does not, and cannot, extend to the intrinsic opacity of the credential
material itself: an OpenPGP cert or a LUKS container needs `sq` or `cryptsetup`, not `cat`,
to make sense of, and no amount of format discipline on cryptid's part changes that — that
opacity comes from the cryptography, not from cryptid. See
[ADR-0001](adr/0001-no-lock-in-scoped-to-cryptids-own-state.md).

Concrete consequences, for cryptid's own state:

- **State is plain files with obvious names.** No databases, no binary formats, no
  index that must be parsed to locate anything. A directory listing explains the layout.
- **State is hand-writable.** The legacy behaviour — where you could manually create a
  datetime-versioned file, drop it in the right directory, and the rotate script would
  treat it exactly as if cryptid had produced it — is the standard. Cryptid reads the
  filesystem as it finds it, and produces nothing it could not also consume from a human.
- **No state may exist only inside cryptid's understanding of it.** Anything cryptid knows
  is either visible in the filesystem or observable by probing.
- **Nothing about cryptid's own state may require cryptid to interpret it.** If a
  bookkeeping file needs a tool to make sense of it, that tool is `cat`.

This is a stronger claim than the Nix-independence rule in [tooling.md](tooling.md), and it
subsumes it.

## INVARIANT: legibility over cleverness

> Elegance is good — simplicity is its own form of elegance. **"Clever" is suspect.** The
> operator must be able to follow the architecture and reverse-engineer the implementation.

This is about the source code, not only the declared rules: cryptid's own implementation
must stay thin and readable by a novice, the way the legacy scripts served as reference
material while their author was still learning the underlying tooling. Where complexity is
genuinely unavoidable — not merely convenient — it must be documented in plain language for
a novice reader, rather than left to be inferred from the code. See
[ADR-0002](adr/0002-legibility-over-cleverness.md).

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

## INVARIANT: rules may resolve, not decide

> A rule may contain mechanical control flow — error handling, existence/prerequisite
> checks, dependency resolution — because these still collapse to one concrete command
> sequence for the state cryptid finds. A rule may **not** contain policy branching:
> inferring *whether or what* to do from observed conditions.

Automatic key rotation triggered because a key looks close to expiry is the canonical
example of what this forbids. That judgment call is made by a human and invoked
explicitly; cryptid does not make it on the rule's behalf. See
[ADR-0003](adr/0003-rules-forbid-policy-branching.md).

This is what makes the next mechanism possible.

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

This is only possible because rules resolve rather than decide: mechanical control flow
still yields one concrete sequence for the state at hand, so `explain` never has to guess
which branch a rule would have taken.

## Mechanism: the runbook is a derived artifact

`RECOVERY.md` (see [tooling.md](tooling.md)) is not hand-maintained prose that silently
drifts. It is a **derived artifact** generated from the actual rule definitions: the manual
procedure for every operation, written into the plaintext portion of the app home
directory, regenerated on every state-mutating cryptid invocation. See
[ADR-0004](adr/0004-generated-documentation-never-hand-maintained.md).

Prose written once and forgotten is how the legacy protocol document and the legacy
scripts drifted apart in the first place.

**RISK:** hand edits made to the app home directory outside of cryptid — which
no-lock-in requires to keep working — can leave `RECOVERY.md` stale between cryptid runs.
This is accepted rather than solved: solving it would require cryptid to detect drift it's
supposed to tolerate. See [threat-model.md](threat-model.md).

## Mechanism: plumbing stays directly runnable

The porcelain/plumbing split in [plugins.md](plugins.md) exists partly for composition, but
mostly for this: **every plumbing operation is individually runnable and individually
readable**, exactly as the "lesser" scripts were. Porcelain is a convenience layer over
plumbing that adds no capability of its own.

If a workflow can do something that no sequence of plumbing commands can do, that is a bug.

## What this changes

Two decisions elsewhere are affected, and are noted at their source:

1. **[schema.md](schema.md)** — implicit creation of a break-glass credential from
   `meta.recovery = "breakglass"` is now the *wrong* call. Declare both, link them explicitly.
   Convenient magic is exactly what this doc forbids.
2. **[state.md](state.md)** — the case for the directory-as-record over a journal is
   strengthened from "defer it" to "a journal must never become authoritative", because a
   journal is a format that requires interpretation.
