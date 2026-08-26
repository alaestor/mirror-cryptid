# A plugin publishes named recipes, and a recipe owns its own proof

`policy.mutually-encryptable` is described by
[ADR-0046](0046-mutually-encryptable-gates-a-groups-apply-on-a-proof.md) as a flag core
understands and a group may set. The `ssh` plugin cannot be asked it. `authorized_keys` is a
disjunction of grants — each line admits one key on its own, no operation involves two
members together — so "every member is usable as a recipient alongside every other" is not
false there, it is unanswerable, and the plugin's schema module refuses it at evaluation
time rather than ignoring it. That refusal is right and the framing that made it necessary
is wrong: the property was never core's to own. *A file containing one public key per line
that is decryptable by either recipient* and *a file containing one public key per line that
authenticates against either key* are different operations over identically shaped files,
and the file's shape is the accident.

So a plugin **publishes a menu of named recipes** in its schema module, and the operator
selects from it. A recipe is an operation the plugin performs on declared inputs to produce
a declared output together with a proof that the output is what it claims: ingredients in,
cake and a proof it is a cake out. `mutually-encryptable` becomes one `age` recipe;
`ssh` publishes its own for what its file actually promises; a `pgp` recipe promises
something else again, and none of them is a word core knows.

**The menu lives in the schema module and nowhere else.** That is the only arrangement in
which selecting a recipe a plugin does not offer is *unrepresentable* rather than checked —
the argument [ADR-0022](0022-composed-plugin-set-derives-the-type-enum.md) makes for the
`type` enum, one level down. The schema module already ships inside the plugin package
([ADR-0041](0041-a-plugin-is-a-package-carrying-both-halves.md)), so this adds no channel,
and the selected recipe reaches the plugin at run time through the evaluated manifest it
already receives in full. Publishing the menu in `describe` as well would be the
two-copies-one-can-be-wrong failure
[ADR-0043](0043-proof-is-mandatory-and-answers-per-target.md) named, and would give up the
evaluation-time refusal [schema.md](../schema.md#validation) exists for.

**A recipe takes arguments, and its ingredients are qualified.** A group's `members` stops
being a list of bare names and becomes a list of ingredient entries — a credential reference
plus whatever the recipe's own schema says may qualify it. This is where `authorized_keys`
per-line options (`command=`, `restrict`, `from=`) belong: they are properties of the grant,
not of the key, since the same key appears in two files with different options and is
unaffected. The mechanism is settled here; `ssh`'s actual option vocabulary is a separate
piece of work, and inventing it in this decision would be settling a plugin's schema in
passing.

**A recipe owns its proof, and `proof` dispatches on the selected recipe.** Age's round trip
and SSH's per-member signature check are two recipes' proofs, not one plugin's proof
branching on what it was handed. A target with no recipe — a lone minted credential — still
uses the plugin's own. This makes ADR-0046 an instance rather than a rule:
[ADR-0044](0044-a-plugin-proof-gates-its-own-irreversible-apply.md)'s gate reads *a recipe's
apply commits only if that recipe's proof succeeds*, one vocabulary where there were two.

**`recipe` retires `rule`.** They were the same object seen from two sides — a rule was the
plugin's implementation of a unit of work, a recipe is that plugin's published entry for the
same work — and keeping both would mean maintaining a distinction nothing enforces. The
merge improves [ADR-0003](0003-rules-forbid-policy-branching.md) rather than straining it:
*a recipe must not infer whether or what to do*, and naming the recipe in schema is
precisely how the operator supplies the decision that would otherwise be a branch. Selection
is sometimes explicit, as when a group names its recipe, and sometimes derived, as when a
credential's `type` and `purpose` determine it the way `materializedBy` is derived and never
written down ([ADR-0042](0042-any-declared-artifact-is-a-verb-target.md)). Nothing else in
the vocabulary moves: artifact, output, input, `requires:`, and generation all stand.

**Considered:** a core-owned generic `policy.proof-gated = true`, with the property's meaning
left entirely to the plugin. Rejected — it discards the evaluation-time pre-refusal that is
the whole argument for the schema being Nix, and it leaves the operator asking for a
guarantee whose content is unwritten anywhere they can read.

**Considered:** keeping `rule` and `recipe` as distinct nouns, the first for generative work
and the second for derived. Rejected — the generative/derived line is about *scheduling*
(confirmation, the downstream closure, garbage collection) and is already drawn by
`requires:`; drawing it a second time through the vocabulary would imply the two kinds of
work have different shapes, which they do not. Minting produces an output and proves it
before committing, exactly as materializing a group does.
