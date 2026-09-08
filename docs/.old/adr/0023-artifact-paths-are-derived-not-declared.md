# An artifact's path is derived from its class and its plugin, never declared

[state.md](../state.md#layout) already fixes the top two levels of the app home: a
`class` of `secret` or `public` picks `private/` or `public/`, and the owning plugin's
type picks the box beneath it. Those two levels are cryptid's alone to decide, so the
schema does not let an operator write them down. A group declares a filename and a class
— `output = "signers.asc"` with `class = "public"` — and evaluation derives
`public/pgp/signs-on-my-behalf/<generation>/signers.asc` from the members' type. An output
declares only its class; its directory follows from the artifact it transforms.

> **Corrected in place.** This paragraph originally derived `public/pgp/signers.asc`, with
> no artifact name and no generation directory. That path is not reachable:
> [state.md](../state.md#every-artifact-is-a-versioned-plugin-owned-output) versions derived
> artifacts like every other output, `home.artifact()` derives `<class>/<type>/<name>/`, and
> `generations.stage()` puts a generation beneath it. Left uncorrected it would have made a
> group's materialization the one artifact in the tree that cannot be rolled back, which is
> a poor property for the file every piece of ciphertext depends on. The decision this ADR
> records is unchanged; the worked example was wrong.

That makes `class` mandatory on groups and outputs, where a credential's `class` can
still default from `exposure`. It also makes group members share a `type`: one
materialization lands in one plugin's box, and a group mixing `pgp` and `age` members
has no box to land in. That is a new refusal, with a fixture.
[ADR-0042](0042-any-declared-artifact-is-a-verb-target.md) later gives that derivation a
name, `materializedBy`, so core can dispatch a group to the plugin that builds its file.

A consequence worth naming, in the same shape
[ADR-0022](0022-composed-plugin-set-derives-the-type-enum.md) named one: `schema.md`'s
validation list has "a `secret`-class artifact is placed in the public subtree" as
something the schema refuses. Under this decision nobody can express that placement, so
the check has nothing to check and the entry leaves the list. Verification of the
*on-disk* tree is a different job and stays with `verify`, which reads paths cryptid did
not just compute.

`schema.md`'s sketch is stale for the same reason. It shows
`output = "public/keyring/signers.asc"` and `output = "public/merged-age/recipients.txt"`,
and neither path is even legal under state.md's layout: `keyring` and `merged-age` are
not credential types. The sketch is reconciled in place rather than left as an
aspiration.

**Considered:** letting the operator write the full path, with an assertion that it
matches the derived one. Rejected — it asks the operator to restate a rule cryptid
already knows, and a rule stated twice is a rule that can disagree with itself. The
error message for a mismatch would explain the derivation anyway, so the derivation may
as well just run.

**Considered:** deriving the filename too, from the group's name. Rejected — inside its
own `<class>/<type>/` box a plugin owns the filenames it produces (state.md again), and
a group's artifact is a real file an operator reads, greps, and hands to other tools.
`signers.asc` and `recipients.txt` carry an extension and a convention that a group name
does not.
