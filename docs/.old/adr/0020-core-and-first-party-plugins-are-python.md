# Cryptid core and every first-party plugin are written in Python

Core is the dispatcher: target resolution, the declared/recorded/observed three-way diff,
composition-graph traversal, computing the union of `requires:` across a multi-target
invocation, atomic temp-area-then-commit moves, file-descriptor delivery of secret
material, and generation bookkeeping. That is a program with a data model, not a
pipeline, and it is written in Python with the standard library only — so cryptid core's
closure is CPython and nothing else. The first-party credential plugins are Python for the
same reason wherever they carry real branching; `pgp` in particular, since it is the
reference implementation the plugin contract gets extracted from and sharing idioms with
core is worth something during that extraction.

This binds the *language*, and the tree the source lives in. It says nothing about how the
resulting executables are packaged: whether a first-party plugin ships inside core's own
derivation or as a package of its own is a distribution question, decided elsewhere, and
"same tree" here must not be read as "same package". Packaging that composes first-party
plugins the way a third-party one composes is consistent with this decision, not a
departure from it.

The decisive argument is [principles.md](../principles.md)'s legibility invariant, which
asks whether someone unfamiliar can read the implementation and diagnose a half-provisioned
token at 3am. An interpreted core is readable *on the recovery medium it ships on*. A
compiled one is not, and no amount of published source repairs that when the situation is
"the ISO in your hand and nothing else."

This binds first-party code only. A third-party plugin may be written in anything —
[ADR-0021](0021-plugin-wire-format-is-json-on-stdio.md)'s subprocess contract is
deliberately language-agnostic, and holding outside contributors to cryptid's own
readability standard would make that agnosticism a fiction.

**Considered:** shell, for continuity with the legacy scripts. Rejected — the legacy
`expect` wrappers and subkey-counting heuristics exist precisely because shell could not
carry that much state, and core is more demanding than those scripts were, not less. A
bash core that did this job would violate the legibility invariant it was chosen to serve.

**Considered:** Rust, for memory hygiene — Python cannot reliably zero a PIN held in an
immutable `str`. Rejected — [threat-model.md](../threat-model.md) already accepts
plaintext exposure while the vault is open as a risk mitigated operationally (offline
ephemeral environment, short sessions, tool state on tmpfs) rather than in code. Adopting
a compiled language to defend memory contents would be buying a guarantee the threat model
explicitly declines to make, at the cost of the readable-on-the-ISO property above.

**Considered:** treating the choice as free, since Nix can package anything. Rejected —
the packaging is free; the 3am reading is not.
