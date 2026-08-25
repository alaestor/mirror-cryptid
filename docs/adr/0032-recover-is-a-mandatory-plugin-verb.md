# `recover` is a mandatory plugin verb

`RECOVERY.md` is derived from the definitions that produced the material
([ADR-0004](0004-generated-documentation-never-hand-maintained.md)) and must be followable
with cryptid gone
([ADR-0017](0017-recovery-invariant-binds-instructions-not-toolchain-availability.md)).
Neither property survives core authoring the prose. Core does not know what a PGP secret
key is for, which of the files in a plugin's box are the ones a person needs, or that `sq`
and `gpg` are the tools that read them; a paragraph it wrote would be a hand-maintained
paragraph wearing a generated file's name. The only thing that knows is the plugin, so the
plugin is asked, and the verb set grows by one: `recover` returns the steps — title, prose,
commands — for using this credential's material without cryptid. Core assembles them under
a frame that contributes ordering and a sentence saying what the document is
(recovery.py), and the same holds for the container itself, which is the backend's
`recovery()` rather than a plugin's, because the backend is what knows how its container
opens.

It is mandatory rather than optional, which is the part worth recording. An optional
`recover` makes no-lock-in a per-plugin courtesy: a credential type could ship, mint
irreplaceable material, and leave a `RECOVERY.md` that silently omits it, and the omission
would be invisible in exactly the situation the document exists for. Requiring it makes
"nobody can use this material without cryptid" a thing that cannot be shipped by accident,
the same way `Vault.recovery` is abstract rather than defaulted.

**Considered:** deriving the document from `explain`'s output instead of adding a verb.
Rejected — the two answer different questions for different readers. `explain` addresses an
operator holding cryptid and describes what cryptid *would do next*; `RECOVERY.md`
addresses a person holding a shell and describes what the material *is* and how to use it
now. Folding them makes one verb answer both, and the answer that gets worse is the
recovery one, because it inherits an audience that already has the tool. **Considered:**
reusing `export`. Rejected for the same reason at smaller scale: `export` produces an
artifact, `recover` produces instructions, and a verb whose return type depends on why it
was called is two verbs.

The plugin protocol's message shapes remain v0 (plugins.py); this records that the *verb
set* grew deliberately and once, not that it is open.
