# An identity is a core entity and an operator's selector, not a PGP block

`identity` was a top-level block the PGP plugin owned, holding a name, a list of `userids`,
and a `primary` naming the credential that certifies for them. Two things were tangled in
it. The user IDs really are PGP's — no other credential type has them, and they stay in the
plugin's `config` on the primary credential, where reuse across identities is a `let`
binding's job rather than a schema feature. The identity itself is not PGP's: it is a person
or role that credentials belong to, exactly as a device is a token they live on, and the
operator wants it as a *scope* — `verify alice`, `apply alice` — which is core's business
and reaches credentials of every type. It therefore becomes a core entity, and the plugin's
top-level block goes away.

It takes the shape `devices` already established, because the relation is the same kind:
`identity = "alice"` sits flat and nullable on the credential, and `identities.<name>` is a
block core validates the reference against and infers nothing from. Nullable because a LUKS
device secret belongs to no person. This extends
[ADR-0007](0007-multiple-identities-are-first-class.md) rather than reversing it — N
identities remain first-class, and are now first-class for every plugin rather than for PGP
alone. As a selector an identity is resolved before dispatch, uniformly for every command:
it expands to the credentials that name it and nothing below the expansion changes. An
identity is never a *target* — it has no artifacts, no directory, and no plugin acts on it.

With `identity` gone, no plugin contributes a top-level option, so `plugin.nix`'s `schema`
narrows to contributing assertions only and the schema's top level closes to core's own
vocabulary. That removes the ambiguity core currently apologizes for at runtime, where it
hands a plugin the entire schema because it cannot know which top-level keys are whose.
Should a plugin need a top-level block later, the answer is decided but unbuilt: a single
`plugins.<name>` container, so the top level stays core's and ownership stays structural.
**Considered:** promoting the `alice/` naming convention into a real hierarchy, so a
credential's name expressed its identity. Rejected because identity, device, host, and
purpose are all cross-cutting axes and a hierarchy privileges exactly one, leaving the other
three as references anyway; `schema.md` already classes those names as a *soft* relation
carrying no enforced meaning, and `home.py` already maps them to directories, so making them
structural would couple the declaration language to the on-disk layout for no gain.
