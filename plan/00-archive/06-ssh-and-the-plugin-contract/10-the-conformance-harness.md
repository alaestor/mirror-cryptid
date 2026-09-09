---
tags:
  - type/plan/task
  - scope/core
status: done
blocked-by:
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/06-migrate-the-plugins-to-recipes]]"
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/07-requires-ceiling-and-binding]]"
  - "[[plan/00-archive/06-ssh-and-the-plugin-contract/08-an-action-carries-its-output-disposition]]"
---

The segment's second deliverable and this project's one planned specification
([[plan/README]]'s "On specification"). Point it at any plugin executable; passing is what
conformant means. Prose beside it, never instead of it.

It goes **last** on purpose. Tasks 05 through 08 are all changing the shapes the harness
would assert, and a harness written first would bake in the contract as it stood before the
grilling decided otherwise.

What it asserts is settled by
[ADR-0047](../../docs/adr/0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md):
the wire shape of an answer, never the vocabulary inside it. A plugin whose `export`
returns a key core has never heard of is conformant, and a harness that grew an opinion
about that would be re-inventing the ABI the YAGNI warning spent three plugins avoiding.

Settled shape, from [[plan/00-archive/06-ssh-and-the-plugin-contract/04-grilling-what-ssh-breaks]] and
the first grilling round before it:

- **Per verb, aggregated to a per-plugin verdict.** A plugin declining a verb — answering
  `not-applicable` for every target it is handed — is conformant, because
  [ADR-0043](../../docs/adr/0043-proof-is-mandatory-and-answers-per-target.md) deliberately
  left it that option. The per-verb breakdown is what a third-party author debugs against;
  the aggregate is what a flake check exits on.
- **Three tiers**: a fake core asserting wire shape only, simulated hardware, real
  hardware. A verb's eligible tier is read from its `describe` requirement ceiling
  ([ADR-0049](../../docs/adr/0049-requires-is-a-ceiling-in-describe-and-binding-in-plan.md)),
  never hardcoded and never read off `plan` — tier eligibility is a property of a verb, not
  of the fixture in hand. Simulated is the *default* for hardware verbs rather than a
  fallback, because many `-sk` operations are inherently destructive and a suite cannot keep
  consuming token state. [[plan/00-archive/07-hardware-simulation]] builds the doubles; this task owes
  it only the selection mechanism.
- **Both a package and a flake check.** Not redundant: the package is what a third-party
  author points at their own executable, the check is cryptid's own composition passing its
  own gate.
- **The contract version is asserted**, and an unrecognised integer is a refusal naming two
  numbers.

# Tasks
- [x] The harness: per-verb assertions over the contract's wire shape, tri-state verdicts
- [x] Tier selection off the `describe` ceiling; the fake-core tier implemented here
- [x] Aggregation to a per-plugin verdict; declining counts as conformant
- [x] Ships as a package and as a flake check; all three first-party plugins pass
- [x] The prose beside it: what conformance means and what it deliberately does not assert
- [x] The shut-vault fixture state for `plan` and `probe` (plan/11/02): a `plan` answer
      never understates work or overstates destruction with the vault shut, and a `probe`
      answer never reports `exists: false` in place of `exists: null` for a target with no
      public half. A fixture-state case, not a hardware one, so it costs nothing to run at
      every tier.

Landed as `src/cryptid/conformance.py` (`cryptid conformance FIXTURE.json`) plus
`checks.conformance` (`modules/core/checks.nix`), fixtures at `tests/conformance/*.json`,
prose in `docs/plugins.md`'s new "The conformance harness" section. `describe`'s `contract`
field did not exist anywhere before this landed — added to `plugins.py` (`CONTRACT_VERSION`,
`KNOWN_CONTRACTS`, enforced in `described()`) and to all four first-party plugins'
`describe()`, since ADR-0047 committed core to refusing an unrecognised version and nothing
implemented that yet. "Never understate work" (the other half of `plan`'s discipline,
alongside "never overstate destruction") is not separately asserted: a generic harness
handed one fixture cannot tell an understated `plan` from a correctly narrow one without
already knowing what full coverage looks like — that half stays a property review-time
judgment checks, not this harness's. The `plan` vault-shut destructive-refusal exception
(ADR-0062) is read leniently, `skipped` rather than `nonconformant`, for the same reason.
