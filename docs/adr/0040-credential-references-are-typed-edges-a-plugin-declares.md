# A credential reference is a typed edge the plugin declares and core resolves

An `outputs` entry names its inputs and core checks them for existence and for cycles, but a
credential could name another credential only through `recovery`, a single hard-coded field.
PGP's primary-certifies-subkey relation has no way to be stated, and any plugin relation
would face the same wall: put it in the plugin's `config` and core cannot see it, because
core has no way to know that one string among a plugin's options is a reference rather than
a curve name. The border this decision draws is that **core owns "this names a declared
artifact" and the plugin owns what the relation means**. A plugin declares which of its
options are references, in a `references` list on the `plugin.nix` contract beside
`purposes`; core resolves them, validates them against the same `declared` predicate
`outputs.inputs` uses, and folds them into the one dependency graph — so cycle refusal now
reaches credentials, which it did not before. Core never learns the word "subkey".

Entries are attribute paths into the credential's `config`, so a nested option needs no new
syntax later, and cardinality is read from the value's shape rather than declared: null
contributes no edge, a string one, a list or attribute set many. The concrete first use is
PGP's `certifiedBy` on a subkey, naming the primary that certifies it — decided here, built
when subkeys are. It replaces a reverse lookup the plugin performs today, scanning every
identity for one that claims this credential and refusing when zero or several do; a direct
edge makes both refusals unrepresentable and answers "which primary?" without a scan.

**Considered:** a core-provided `credentialRef` option type, found by reflecting over each
plugin's declared options, on the theory that a list can be forgotten while a type cannot.
Tested against the evaluator, and rejected on the evidence. A wrapped type reports as
`nullOr` or `listOf` with the marker buried in `nestedTypes` at unbounded depth, so finding
references means a recursive descent, and the value must then be extracted by a second walk
that dispatches on shape — the same shape dispatch the list-based design needs, with a walk
in front of it. Its safety advantage does not survive inspection either: a plugin that
writes `types.str` where it meant a reference is exactly as unregistered as one that forgets
the list, and nothing can assert against it, whereas core *can* assert that every listed path
resolves to an option that exists. The list also reads as documentation in the one file that
already declares what a plugin is. **Considered:** an untyped `inputs` list on credentials,
mirroring `outputs`. Rejected because it discards the role: a subkey's certifier and its
other dependencies would be indistinguishable, and the plugin would recover the distinction
by scanning — the reverse lookup this decision exists to remove. Which channel delivers a
plugin's schema module to core is a separate question, and belongs to
`plan/03-plugin-distribution/`.
