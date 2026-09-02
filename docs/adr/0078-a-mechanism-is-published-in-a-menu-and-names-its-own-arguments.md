# A mechanism is published in a menu and names its own arguments

`outputs.<name>` is `{ mechanism; inputs; class }`: `mechanism` is a free string, and
`inputs` is a flat list of artifact references. Neither survives contact with the first real
mechanism.

**`mechanism` is now checked against a published menu**, exactly as `recipe` is
([ADR-0048](0048-a-plugin-publishes-recipes-and-a-recipe-owns-its-proof.md)). A plugin's
schema module gains `mechanisms`, a sibling of `recipes`; naming a mechanism no installed
plugin publishes is refused at evaluation rather than discovered when `apply` cannot dispatch.
This is [ADR-0022](0022-composed-plugin-set-derives-the-type-enum.md)'s argument about the
`type` enum, one block further along, and it is what makes
[ADR-0071](0071-host-material-sealing-is-a-mechanism-the-age-plugin-publishes.md)'s
`<plugin>-<mechanism>` naming a checkable namespace rather than a habit.

**A mechanism names its own arguments**, in a `config` block on the output, layered by the
publishing plugin the way a credential's and a landing's already are
([ADR-0037](0037-plugin-options-nest-under-config.md),
[ADR-0064](0064-a-landing-is-a-first-class-artifact.md)). `age-encrypt` declares
`config.material` and `config.recipients`; `inputs` becomes **derived** from them, never
authored, the way `materializedBy` is ([ADR-0042](0042-any-declared-artifact-is-a-verb-target.md)).

The flat list is what forces this. It cannot say which entry is the private material and
which is the recipient set, so reading an output correctly requires knowing what its
mechanism does, and reordering a list silently re-targets a private key. A positional
convention makes that failure unenforceable; naming the roles makes it unrepresentable. The
same block carries a mechanism's non-reference arguments, which have nowhere to live today.

**Considered:** positional convention -- `inputs[0]` is the subject, the rest are
parameters. Rejected: cheap, unreadable, and the one class of error it permits is
catastrophic and silent.

**Considered:** authoring `inputs` *and* adding `config` for non-references only, with each
plugin asserting the two agree. Rejected: two sources for one fact, which is the
two-copies-one-can-be-wrong failure ADR-0043 already named.

The cost is that a mechanism must now exist somewhere before a fixture may name it, so
`qrencode` and `pgp-paperkey` need their menus published alongside this change even though
neither plugin is built. That is the same order of work publishing a `recipe` menu already
took, and it is the point: an unowned mechanism name is now a question the schema asks rather
than one deferred to runtime.
