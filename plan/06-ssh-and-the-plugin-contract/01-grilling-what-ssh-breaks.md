---
tags:
  - type/plan/task
  - scope/ssh
  - scope/core
status: todo
blocked-by:
  - "[[plan/05-age-and-joint-operations]]"
---

Find out what SSH breaks, then decide what the contract is. In that order: the YAGNI
warning this segment exists to honour is specifically a warning against deciding first.

The honest version of this task is that it cannot be fully written until `age` is built
and `ssh` has been attempted. What it *can* do is name the places the current shape is
already suspicious, so the attempt is an experiment with a hypothesis rather than a
surprise.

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

## Questions the harness has to answer

- What does the harness *run*? A plugin's verbs consume entropy, touch hardware, and want
  a vault. A conformance run cannot mint real credentials into real state, and a plugin
  that only passes against fakes has not been proven conformant.
- Is conformance per-verb, or per-plugin? `proof` is optional-by-absence for a lone node
  and `pgp` has no implementation of it at all; `export` may be similar.
- Does the harness ship as a package, a flake check, or both? First-party plugins are
  packages now ([ADR-0041](../../docs/adr/0041-a-plugin-is-a-package-carrying-both-halves.md)),
  so a check that runs the harness over `official-plugins ++ thirdparty-plugins` is
  mechanically available.
- What is versioned, and how does a plugin declare which contract version it implements?
  Independently-versioned executables is the premise; nothing today carries a version.
- Which of `plugins.py`'s current behaviours are *contract* and which are cryptid's
  private convenience? The JSON-on-stdio framing is ADR-0021 and is contract. The rest is
  undecided until written down.

> [!TIP]
> `ssh-keygen`'s key formats, agent behaviour, and the `-sk` surface are external-ecosystem
> questions. See [[plan/README]]'s grilling-task convention.

# Tasks
- [ ] Read `docs/plugins.md`'s verb contract, ADR-0008, ADR-0021, ADR-0032, and whatever
      [[plan/05-age-and-joint-operations]]'s grilling settled about `proof`
- [ ] Attempt `ssh` against the existing shape and record concretely where it fights
- [ ] Settle what is contract and what is cryptid's private convention
- [ ] Settle contract versioning
- [ ] Settle what the harness runs against, given verbs that consume entropy and hardware
- [ ] ADR for the contract's boundary and its versioning scheme
- [ ] Write `docs/`'s account of the contract, beside the harness rather than instead of it
- [ ] Write the implementation task(s) this grilling turns out to need
