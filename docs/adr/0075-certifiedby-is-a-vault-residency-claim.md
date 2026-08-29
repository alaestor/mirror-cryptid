# `certifiedBy` is a claim about vault residency, not a relationship that can be asserted later

[ADR-0070](0070-pgp-accepts-hardware-exposure-for-a-primary-and-the-sig-collision-is-unrepresentable.md)
gave a subkey a `certifiedBy` edge naming the primary that certifies it, and
[ADR-0065](0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md) gave a landing two
origin recipes. Nothing said what happens when one credential carries both, and the pair is
representable today: `modules/plugins/_schema/pgp.nix` lists `generate-on-card` with no
`certifiedBy` interaction at all. **A credential may not name a `certifiedBy` primary and
carry a `generate-on-card` landing.** `certifiedBy` says a specific primary's secret key
signed this key's binding signature, and that sentence can only be made true where both
secrets are in one process at one moment — which is the vault, and only the vault.

The immediate evidence is a signing subkey. An RFC 4880 binding for a sign-capable subkey
carries an embedded primary key binding signature (type `0x19`), made *by the subkey* over a
hash naming the specific primary it is being bound under. A key generated on a card cannot
produce one on demand through `sq`, which insists on authoring the backsig itself and has no
flag to accept a pre-made one — verified empirically, and structural to how `sq key subkey
bind` is implemented rather than a missing flag. But the tool limitation is corroboration,
not the decision. `sq` is a tool and tools change;
[ADR-0017](0017-recovery-invariant-binds-instructions-not-toolchain-availability.md) already
refuses to let toolchain availability carry a design invariant. The decision is that
"certified by that primary" is a fact established *when material is minted*, and a recipe
whose whole value proposition is that material never existed off the token is a recipe where
that fact was never establishable.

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
model, not the plumbing, is what was wrong. **Considered:** supporting the pair for encrypt
and authenticate only, since those bind cleanly with no backsig. Rejected for the same
reason as the first: `certifiedBy`'s meaning would depend on `purpose`.
