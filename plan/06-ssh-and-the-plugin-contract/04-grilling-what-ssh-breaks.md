---
tags:
  - type/plan/task
  - scope/ssh
  - scope/core
status: todo
blocked-by:
  - "[[plan/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]]"
  - "[[plan/06-ssh-and-the-plugin-contract/02-research-the-ssh-ecosystem]]"
  - "[[plan/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin]]"
---

Find out what SSH breaks, then decide what the contract is. In that order: the YAGNI
warning this segment exists to honour is specifically a warning against deciding first.

The honest version of this task is that it cannot be fully written until `age` is built
and `ssh` has been attempted. What it *can* do is name the places the current shape is
already suspicious, so the attempt is an experiment with a hypothesis rather than a
surprise.

## Settled before the attempt

A first grilling round closed the questions that did not need the attempt. These are
decided; do not relitigate them.

- **The plugin files are split first**, mechanically and per-plugin, hoisting nothing.
  That is [[plan/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]]. Whether the
  overlap warrants a shared library — its own flake output that plugins depend on, never
  plugins bundled together — is still this task's ADR to answer.
  > [!NOTE]
  > The split (01) deliberately stays inside the existing single-`src/`,
  > single-`pyproject.toml` layout — `plugin_pgp.py` → `plugin_pgp/`, nothing moves
  > between plugins, no packaging change. But a shared library, if this ADR concludes one
  > is warranted, plausibly *can't* stay there: `dependencies = []` per plugin package and
  > "never plugins bundled together" (ADR-0041) both point toward each plugin becoming its
  > own top-level Python package — e.g. `src/cryptid-plugin-<name>/`, with its own
  > `package.nix` (possibly composed in by the module system rather than hand-written
  > per plugin, mirroring `mkCryptidPlugin`) — rather than a module inside `cryptid`
  > importing a library module also inside `cryptid`. Flagging this now so the eventual
  > multi-package layout isn't a surprise decided by inertia; the ADR should say so
  > explicitly either way.
- **The harness runs three tiers**: a fake core asserting wire shape only, simulated
  hardware, and real hardware. Which tier a verb is eligible for is read from the
  requirements `docs/plugins.md` already has plugins declare per verb, never hardcoded.
  The middle tier is the *default* for hardware verbs rather than a fallback, because
  many `-sk` operations are inherently destructive and a test suite cannot keep consuming
  token state. [[plan/07-hardware-simulation]] builds the doubles; this segment only owes
  it a tier-selection mechanism that does not need reopening.
- **A plugin declares its contract version in `describe`'s response**, not in Nix
  metadata. [ADR-0029](../../docs/adr/0029-the-schema-is-evaluated-at-runtime-not-frozen-into-the-build.md)
  made the same call for the schema, and one fact wants one source — the objection
  [ADR-0041](../../docs/adr/0041-a-plugin-is-a-package-carrying-both-halves.md) raised
  against a plugin's name arriving from two places.
- **The harness ships as both a package and a flake check.** These are not redundant: the
  package is what a third-party author points at their own executable, the check is
  cryptid's own composition passing its own gate.

## Where the shape is already suspicious

- **`authorized_keys` is consumed elsewhere.** Every artifact so far is either cryptid's
  own state or something an operator reads. An `authorized_keys` file exists to be
  installed on a host, which is the export/rekey territory `plugins.md` deliberately keeps
  inside cryptid for confidentiality-class reasons. Does the third plugin drag the export
  mechanism forward with it, or does it stop at producing the file?
- **A public key is a line, not a file.** `pgp` writes `cert.pgp`, `age` writes a
  recipient; SSH's public half is a single string that wants to be concatenated with
  others. The "artifact is a file in a box" assumption may not survive it.
- **Break-glass is SSH's whole point.** ADR-0008 chose SSH for independent revocability.
  Whatever `proof` turned out to mean in [[plan/05-age-and-joint-operations]] has to mean
  something for a credential whose value is that it is *not* jointly used.
- **`recover` is mandatory** (ADR-0032). SSH's recovery story is the strongest of the
  three -- `ssh-keygen` is everywhere -- which makes it the best test of whether
  ADR-0017's "instructions, not toolchain availability" framing holds up.

## Questions the harness still has to answer

The tier model, the versioning mechanism, and the packaging are settled above. What
remains needs the attempt:

- Is conformance per-verb, or per-plugin? `proof` is optional-by-absence for a lone node
  and `pgp` has no implementation of it at all; `export` may be similar. A per-plugin
  verdict has to say something about a verb a plugin legitimately declines.
- Which of `plugins.py`'s current behaviours are *contract* and which are cryptid's
  private convenience? The JSON-on-stdio framing is
  [ADR-0021](../../docs/adr/0021-plugin-wire-format-is-json-on-stdio.md) and is contract.
  The rest is undecided until `ssh` has pushed on it.

> [!TIP]
> `ssh-keygen`'s key formats, agent behaviour, and the `-sk` surface are external-ecosystem
> questions. See [[plan/README]]'s grilling-task convention.

# Tasks
- [x] Attempt `ssh` against the existing shape and record concretely where it fights —
      [[plan/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin]], whose "Where it
      fought" section is this grilling's evidence
- [ ] Read `docs/plugins.md`'s verb contract, ADR-0008, ADR-0021, ADR-0032, and whatever
      [[plan/05-age-and-joint-operations]]'s grilling settled about `proof`
- [ ] Settle what is contract and what is cryptid's private convention
- [ ] Settle whether the `pgp`/`age` overlap warrants a shared library package
- [ ] ADR for the contract's boundary and its versioning scheme
- [ ] Write `docs/`'s account of the contract, beside the harness rather than instead of it
- [ ] Write the implementation task(s) this grilling turns out to need
