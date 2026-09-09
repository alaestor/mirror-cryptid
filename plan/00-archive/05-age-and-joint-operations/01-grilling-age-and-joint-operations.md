---
tags:
  - type/plan/task
  - scope/age
  - scope/core
status: done
blocked-by: []
---

Settle what `proof` and groups actually mean in code, before writing the plugin that needs
them. The design is written -- `artifact-model.md` owns the semantics, `protocol.md` the
credential inventory, ADR-0010 the operation's independence -- but nothing has been built
against any of it, and prose that has never been implemented is prose that has never been
tested.

## Where it stands today

`plugins.py` lists six verbs (`describe`, `plan`, `apply`, `probe`, `export`, `recover`).
`proof` is *not* among them: it is designed, has an ADR, and has no dispatcher path.
`plugin_pgp.py` explains its own absence as scope rather than refusal. So this segment adds
a verb to the wire protocol, which makes it a contract change, which is why it grills first.

Groups exist in the schema and in the refusal corpus; no code materialises one. There is no
derived artifact anywhere in the tree yet -- every artifact `pgp` produces is generative.

## Questions to settle

- **Is `proof` a seventh verb, or a mode of an existing one?** A round trip needs an
  identity and a recipient, which may be two different credentials owned by the same plugin
  or, in principle, by two plugins. What does core hand a plugin so it can prove a *pair*,
  and what does it hand it for a lone node that has no pair -- silence, or an explicit
  "not applicable" that is distinguishable from a failure?
- **Where does `proof`'s throwaway plaintext live?** A round trip encrypts something and
  decrypts it again. `threat-model.md`'s plaintext-exposure risk applies, and
  ADR-0011's zero-trace rule says a failed proof leaves nothing behind -- including,
  presumably, the test payload.
- **Does `apply` call `proof` before committing?** `artifact-model.md` says it should and
  records that it doesn't. Deciding yes makes `proof` load-bearing on the atomic-commit
  path and gives it a hardware-touch cost later; deciding no leaves minting committing on
  faith. Whichever way, `artifact-model.md`'s known-gaps entry gets resolved rather than
  restated.
- **What is a group's output artifact, mechanically?** `recipients.txt` is named
  everywhere. Who owns the file -- the group, core, or the plugin whose members it lists?
  Where does it live under `state.md`'s layout, given a group can mix nothing (ADR: groups
  refuse mixed types) but its members are per-plugin?
- **What re-derives it, and when?** Membership changes; the file goes stale. Is staleness a
  `verify` finding, an `apply` consequence, or both? This is the dependency graph's first
  real exercise and the answer generalises to every derived artifact after it.
- **What does `policy.mutually-encryptable` do at apply time**, beyond the schema refusal
  that already exists? Is proving the pairing *the* enforcement, making the policy a
  `proof` obligation rather than a static check?
- **Does the `probe` gap close here?** Core drops `observed["key"]` today, so a missing
  secret key passes `verify` silently with the vault open. Adding a second plugin doubles
  the evidence being discarded.
- **Algorithm, concretely.** ADR-0024 makes `algorithm` a mandatory shared-base field, and
  `protocol.md` records a real incompatible pair in the operator's current inventory (a
  post-quantum age break-glass key against a conventional resident key). What are age's
  legal algorithm values, and does the plugin or the schema know them?

## Not in scope

Hardware. `age-plugin-yubikey` is PIV, and PIV is [[plan/00-archive/07-hardware-simulation]] and
[[plan/00-archive/09-hardware-credentials]]. A `hardware`-tier age credential is refused loudly here.

Contract extraction. Two plugins is not three.

> [!TIP]
> Age's plugin/identity mechanics and the current state of `rage`, `age-plugin-yubikey`,
> and post-quantum age variants are an external-ecosystem question. See
> [[plan/README]]'s grilling-task convention: ask for a search-agent transcript rather
> than guessing.

## What it settled

Three questions turned out to rest on defects in the tree rather than on open design.
Nothing could resolve a group at all -- `manifest.resolve()` reads a `type` the `groups`
submodule never declared -- so the group half of this segment was blocked on a `KeyError`,
not on a decision. ADR-0023's worked path had no artifact name and no generation directory
in it, which would have made a group's materialization the one artifact in the tree that
cannot be rolled back. And the `probe` gap was misdiagnosed: core is not dropping evidence,
nobody is forming the judgment, and under ADR-0038 the plugin is the one that may.

The external-ecosystem answer changed one thing materially. Age constrains recipients with
**stanza labels**, so the live break-glass bug was never undecryptable ciphertext -- age
refuses to encrypt to the pair. That makes `proof` an appeal to the tool rather than a
compatibility table cryptid would have to maintain, and it makes equality between algorithm
strings a faithful model of age's rule rather than the blunt conservative instrument
ADR-0024 described. Transcript: `Age Encryption Protocol and Plugin Mechanics.json`.

# Tasks
- [x] Read `docs/artifact-model.md` (Groups, Verify and proof, Known gaps),
      `docs/protocol.md`'s age inventory, ADR-0010, ADR-0024, and
      [ADR-0006](../../docs/adr/0006-algorithm-choice-is-policy-compatibility-is-protocol.md)
- [x] Settle `proof`'s place in the verb contract and what core passes it -- ADR-0043:
      mandatory, tri-state, per target; ADR-0042: a group is a target
- [x] Settle whether `apply` proves before committing, and resolve
      `artifact-model.md`'s known-gaps entry either way -- ADR-0044: the gate is the
      plugin's, because the staging area is
- [x] Settle the group output artifact: owner, location, and what re-derives it --
      ADR-0042 and ADR-0045; ADR-0023 corrected in place
- [x] Settle what `policy.mutually-encryptable` enforces at apply time -- ADR-0046
- [x] Decide whether the `probe` gap closes in this segment or gets its own -- closes here,
      in [[plan/05-age-and-joint-operations/02-groups-as-targets]]
- [x] ADR for anything hard to reverse -- ADR-0042 through ADR-0046, one decision each
- [x] Patch `docs/plugins.md` and `docs/artifact-model.md` to match what was settled, plus
      `schema.md`, `state.md`, `protocol.md`, and `CONTEXT.md`
- [x] Write the implementation task(s) this grilling turns out to need -- tasks 02 to 05
