# `certifiedBy` is a claim about co-residency, not a relationship that can be asserted later

[ADR-0070](0070-pgp-accepts-hardware-exposure-for-a-primary-and-the-sig-collision-is-unrepresentable.md)
gave a subkey a `certifiedBy` edge naming the primary that certifies it, and
[ADR-0065](0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md) gave a landing two
origin recipes. Nothing said what happens when one credential carries both, and the pair is
representable today: `modules/plugins/_schema/pgp.nix` lists `generate-on-card` with no
`certifiedBy` interaction at all. **A credential may not name a `certifiedBy` primary it is
not co-resident with**: vault-resident when the subkey is minted in the vault, landed on the
same device when the subkey is minted on card. `certifiedBy` says a specific primary's secret
key signed this key's binding signature, and that sentence can only be made true where both
secrets are in one place at one moment. There are exactly two such places — one vault, or one
card — and no offline primary can reach across into a token to make it true of material
generated there.

The immediate evidence is a signing subkey. An RFC 4880 binding for a sign-capable subkey
carries an embedded primary key binding signature (type `0x19`), made *by the subkey* over a
hash naming the specific primary it is being bound under. A key generated on a card cannot
produce one on demand through `sq`, which insists on authoring the backsig itself and has no
flag to accept a pre-made one — verified empirically, and structural to how `sq key subkey
bind` is implemented rather than a missing flag. But the tool limitation is corroboration,
not the decision. `sq` is a tool and tools change;
[ADR-0017](0017-recovery-invariant-binds-instructions-not-toolchain-availability.md) already
refuses to let toolchain availability carry a design invariant. The decision is that
"certified by that primary" is a fact established *when material is minted*, by whatever held
both secrets at that moment. For `copy-to-card` that is the vault. For `generate-on-card` it
is the card itself, which mints a whole keyset in one invocation and signs its own subkey
bindings ([ADR-0076](0076-an-on-card-keyset-is-one-certificate.md)) — so the field is
perfectly meaningful there, and names a primary landed on that same device. What is never
establishable is the third case the schema currently permits: an offline primary named by
material that was generated on a token it has never been inside.

An operator loses nothing they did not already choose. `copy-to-card` mints the subkey in the
vault under its primary and stages it onto the token, and ADR-0065 records that it "never
destroys the vault copy". Naming `generate-on-card` *is* the operator saying they prefer
never-off-token to recoverable; this ADR only makes the second consequence of that choice
visible — the key is its own anchor, or it is anchored by something already on the token
([ADR-0076](0076-an-on-card-keyset-is-one-certificate.md)), never by an offline primary
reaching across.

The refusal is an **evaluation-time** one in `modules/plugins/_schema/pgp.nix`, beside
ADR-0070's SIG-collision refusal and for its reason: the pair is a property of the
declaration, knowable with no token in hand, so the operator hears it from `nix` rather than
after plugging something in. `plugin_pgp/scope.py`'s existing refusals stay as the
defence-in-depth they already are.

`certifiedBy` keeps exactly one meaning, and this narrows where it may appear rather than
what it says. It remains the edge `plugin_pgp/mint.py` reads to find whose secret signs a
binding, and the `references` edge
([ADR-0040](0040-credential-references-are-typed-edges-a-plugin-declares.md)) that orders
minting so a subkey cannot precede its primary. What varies by recipe is the primary's
**residency** — vault-resident for `copy-to-card`, co-resident on the same device for the
on-card case — not the relationship the field asserts.

**Considered:** letting the offline primary cross-certify the card's own certificate
instead — a third-party certification over its user ID rather than a subkey binding.
Rejected: it works with `sq` unmodified, but it makes `certifiedBy` mean one thing for
encrypt and authenticate and a materially different thing for sign, which is the
"one field, two meanings" failure ADR-0064 was written to eliminate. **Considered:** having
cryptid speak PSO:COMPUTE DIGITAL SIGNATURE itself to make the card author its own backsig.
Rejected as the expensive branch to a destination this ADR does not want to reach; the
model, not the plumbing, is what was wrong. **Considered:** admitting an offline primary for
encrypt and authenticate only, since those bind cleanly with no backsig. Rejected for the
same reason as the first: `certifiedBy`'s meaning would depend on `purpose`. Note that
co-residency is not a carve-out of that kind — it is the rule itself, applies to every
purpose alike, and turns on where the material was minted rather than on what it is for.
**Considered:** refusing `certifiedBy` on any `generate-on-card` landing outright, flatly.
Rejected — it would leave an on-card keyset's subkeys with no declared edge to their primary
at all, and composition would go back to being inferred from co-location, which
[ADR-0009](0009-composition-is-declared-not-inferred.md) forbids.
