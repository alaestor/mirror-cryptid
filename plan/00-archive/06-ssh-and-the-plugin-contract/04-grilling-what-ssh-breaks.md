---
tags:
  - type/plan/task
  - scope/ssh
  - scope/core
status: done
blocked-by:
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]]"
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/02-research-the-ssh-ecosystem]]"
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin]]"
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
  That is [[plan/00-archive/06-ssh-and-the-plugin-contract/01-split-the-plugin-files]]. Whether the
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
  token state. [[plan/00-archive/07-hardware-simulation]] builds the doubles; this segment only owes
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

# What was decided

The second grilling ran against
[[plan/00-archive/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin]]'s findings. Five ADRs,
0047 through 0051, and the implementation tasks below.

- **[ADR-0047](../../docs/adr/0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md)
  — the contract is small on purpose.** A behaviour is contract iff a third party cannot be
  conformant without it; everything cryptid's own plugins merely share is convention. So
  three `export` shapes across three plugins is the correct number, not a defect, and the
  harness asserts wire shape rather than vocabulary. Versioned by one monotonic integer in
  `describe`, refused rather than negotiated.
- **[ADR-0048](../../docs/adr/0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md)
  — recipes.** The segment's centre of gravity. A plugin publishes a menu of named recipes
  in its own schema module; a recipe takes qualified ingredients; a recipe owns its proof
  and gates its own apply on it. `policy.mutually-encryptable` becomes one `age` recipe
  rather than a property core understands, and ADR-0046 becomes an instance of ADR-0044.
  `recipe` retires `rule`.
- **[ADR-0049](../../docs/adr/0049-requires-is-a-ceiling-in-describe-and-binding-in-plan.md)
  — requirement granularity.** `describe`'s per-verb block is a ceiling; `plan`'s is
  binding. A plugin reached without its declared requirements raises rather than answering
  `not-applicable`, which settles the two-plugins-two-behaviours split the prototype found.
  Harness tier selection reads the ceiling.
- **[ADR-0050](../../docs/adr/0050-no-shared-plugin-library-yet.md) — no shared library.**
  Two identical small files and one parameter is under the bar; the harness is what makes
  plugins agree, not shared code. The `src/cryptid-plugin-<name>/` layout the note above
  flagged stays closed *because* the library is unwarranted, and both reopen together if
  genuinely util-shaped overlap ever appears.
- **[ADR-0051](../../docs/adr/0051-an-action-is-argv-plus-its-output-disposition.md) — an
  action is argv plus its output disposition.** Amends ADR-0031 to cover what happens to a
  command's output, so `plan`'s printed sequence stays runnable by a person.

Prose rather than ADRs, all landed in `docs/plugins.md`: the plugin owns its artifact's
canonical bytes (a tool's output is an input to the plugin), and `/dev/fd/<n>` generalises
from secret delivery to any tool that insists on a path.

Deliberately not decided, and named so the absence is a choice: **certificates** are a new
capability rather than a missing verb — ADR-0008 keeps SSH so an operator can break in and
revoke a *resident* key, which asks nothing of SSH itself, and revoking an SSH credential is
a membership change cryptid already re-derives. **Export/rekey** is not dragged forward:
nothing forced it, and an `authorized_keys` file is useful sitting still. **SSH's per-line
option vocabulary** waits for its own task; ADR-0048 settles only where options belong.

Conformance is judged **per verb**, aggregated to a per-plugin verdict, with a plugin
declining a verb counted as conformant.

# Tasks
- [x] Attempt `ssh` against the existing shape and record concretely where it fights —
      [[plan/00-archive/06-ssh-and-the-plugin-contract/03-prototype-the-ssh-plugin]], whose "Where it
      fought" section is this grilling's evidence
- [x] Read `docs/plugins.md`'s verb contract, ADR-0008, ADR-0021, ADR-0032, and whatever
      [[plan/05-age-and-joint-operations]]'s grilling settled about `proof`
- [x] Settle what is contract and what is cryptid's private convention
- [x] Settle whether the `pgp`/`age` overlap warrants a shared library package
- [x] ADR for the contract's boundary and its versioning scheme
- [x] Write `docs/`'s account of the contract, beside the harness rather than instead of it
- [x] Write the implementation task(s) this grilling turns out to need — 05 through 09
