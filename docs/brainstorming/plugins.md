# Plugins

## Surface

**Owns:** plugin kinds, the rule contract, capability and interaction-requirement
declaration, and the interaction UX that follows from them.

**Defers:** what rules produce → [artifact-model.md](artifact-model.md). Specific tool
invocations → [tooling.md](tooling.md).

---

## YAGNI warning, up front

> Writing a general plugin ABI for three plugins you already have and already understand is
> how this project dies.

The **data model** is worth designing carefully in advance. The **plugin interface** is
not — it should be *discovered*. Recommended order:

1. Implement PGP concretely, with no abstraction. Let it be ugly.
2. Implement age. Notice what it wants to share.
3. Implement SSH. Extract the contract only where the third one fights the shape.

Everything below is therefore a **sketch of an expected shape**, not a specification. Any
part of it that survives contact with the second implementation unchanged should be
regarded with suspicion.

## Three kinds

### Mechanism plugins — the ordinary case

Pure transformations: inputs in, outputs out. QR encoding, paperkey, merging public keys,
extracting a certificate from a key, importing into a tool keystore.

These are the *normal* case. They are deterministic, produce derived artifacts, need no
consent, and can be re-run freely. Nothing about them is special-cased.

### Credential plugins — the unusual case

`pgp`, `age`, `ssh`. Unusual because they consume entropy and touch hardware, and so
produce generative artifacts.

Each owns its credential type end to end, **including how it lands on a token** — because
each uses a different applet (OpenPGP, PIV, FIDO2) with genuinely different mechanics that
share little worth abstracting over.

### Device plugins — the token itself

`yubikey`. Owns the *device* lifecycle: reset, PIN/PUK/management-key policy, touch policy,
retry counters, attestation, serial enumeration. This is the legacy `yubi-reset` and
friends, and it has no business knowing what age is.

> [!IMPORTANT]
> A device plugin must not be a hub that knows about every credential type — that is the
> design trap. Credential plugins **declare dependencies on device capabilities**
> ("I need the OpenPGP applet, admin PIN, one touch") rather than the device plugin
> knowing how to provision an age key.

## Contract sketch

| Verb | Class | Purpose |
|---|---|---|
| `describe` | — | Capabilities, supported purposes, schema attributes understood |
| `plan` | — | Given desired state, report what would be done. Never mutates. |
| `apply` | — | Perform the rule. Produces declared outputs. |
| `probe` | — | Report observed reality. **Mandatory** — `verify` depends on it. |
| `export` | derived | Emit public material |

`probe` is non-negotiable: it is what makes the record a cache rather than an authority,
per [artifact-model.md](artifact-model.md#verify).

Interface style: an executable receiving JSON on stdin and emitting JSON on stdout. Keeps
plugins language-agnostic and lets the legacy shell scripts become plugin implementations
almost unchanged — which is a real migration advantage, not an afterthought.

## Interaction requirements: the differentiating feature

The stated goal is not to *eliminate* interaction — hardware tokens require touch by
design — but to **minimize and make it predictable**. This should be architectural, not
incidental.

Every rule declares its requirements up front:

```
requires:
  - vault-unlocked
  - card-present: yubikey-primary
  - pin: admin
  - touch: 2
```

A workflow can then:

1. compute the union of requirements across the whole plan
2. **fail before any mutation** if something is missing — wrong card inserted, vault
   unavailable
3. prompt once for everything: passphrase, PINs
4. hold credentials for the session in an agent or on tmpfs
5. batch and *announce* touches: `touch 3 of 7`

This converts "twenty scattered prompts you cannot anticipate" into "one unlock and a
predictable drumbeat of touches." It is the single largest UX improvement over the legacy
scripts, and it is only possible because requirements are *declared* rather than
discovered by running the operation.

- **OPEN:** how are PINs held for a session? An agent process, tmpfs files, or file
  descriptors? `oct` accepts PINs via file descriptors, which avoids PIN files on disk —
  see [tooling.md](tooling.md).
- **OPEN:** partial failure. If touch 5 of 7 times out, what is the recovery story?
  Generative artifacts already created are recorded and not repeated, but this needs to be
  designed rather than discovered.

## Plan / apply

Given that operations are destructive, irreversible, and involve hardware, a dry run is
not a nicety:

```
cryptid plan rotate-all      # full sequence, every artifact, every touch
cryptid apply rotate-all
```

`plan` output is the natural place to surface the derived/generative split — derived work
listed as routine, generative work called out as consequential and requiring confirmation.

## Porcelain and plumbing

Following git's dichotomy, and the legacy "lesser"/"greater" script distinction:

- **Plumbing** — `cryptid <plugin> <verb> <target>`. One rule, one invocation. Flexible,
  verbose, composable. The legacy "lesser" scripts.
- **Porcelain** — `cryptid <workflow>`. Composed sequences with the batched-interaction
  handling above. The legacy "greater" scripts.

Workflows are declared, not scripted, and select credentials by property rather than by
name:

```
rotate: all credentials where type == age and exposure != offline
```

Property-based selection is what makes workflows survive schema growth. `rotate-all` should
not need editing when a new host subkey is declared — which is exactly the failure the
legacy scripts exhibit today.
