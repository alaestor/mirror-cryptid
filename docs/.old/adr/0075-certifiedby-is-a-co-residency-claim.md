# `certifiedBy` is a claim about co-residency, not a relationship that can be asserted later

> **Corrected in place.** This ADR originally refused an offline primary naming any
> `generate-on-card` subkey as `certifiedBy`, for every purpose alike. That refusal was too
> wide: it folded a real tooling gap (a sign-capable subkey needs an embedded backsig `sq`
> cannot author without the subkey's secret) together with a taste argument against
> encrypt/authenticate subkeys, which need no backsig and bind cleanly with the offline
> primary alone. The taste argument (below, "one field, two meanings") is exactly the kind
> of call [ADR-0038](0038-judgment-follows-scope.md) says core should not make on the
> operator's behalf, especially once the case it was protecting against — sign — has its
> own honest reason to stay refused. See the "Encrypt and authenticate need no backsig"
> section for the corrected rule. The sign-capable refusal, and the reasoning for it below,
> stand unchanged.

[ADR-0070](0070-pgp-accepts-hardware-exposure-for-a-primary-and-the-sig-collision-is-unrepresentable.md)
gave a subkey a `certifiedBy` edge naming the primary that certifies it, and
[ADR-0065](0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md) gave a landing two
origin recipes. Nothing said what happens when one credential carries both, and the pair is
representable today: `modules/plugins/_schema/pgp.nix` lists `generate-on-card` with no
`certifiedBy` interaction at all. **A sign-capable credential may not name a `certifiedBy`
primary it is not co-resident with**: vault-resident when the subkey is minted in the vault,
landed on the same device when the subkey is minted on card. `certifiedBy` says a specific
primary's secret key signed this key's binding signature, and for a sign-capable subkey that
sentence can only be made true where both secrets are in one place at one moment. There are
exactly two such places — one vault, or one card — and no offline primary can reach across
into a token to make it true of material generated there.

The evidence is a signing subkey specifically. An RFC 4880 binding for a sign-capable subkey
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
establishable for a sign-capable subkey is an offline primary named by material that was
generated on a token it has never been inside.

## Encrypt and authenticate need no backsig

The embedded backsig only exists because a sign-capable subkey could otherwise be bound
under a primary without its own consent, and forge signatures that appear to belong to that
identity. Encrypt- and authenticate-capable subkeys carry no such risk and RFC 4880 asks for
no embedded signature from them: the primary's own binding signature is the whole fact,
made entirely with material the primary already holds — its own secret, and the subkey's
*public* key, which a card can export without ever exposing what generated it. Nothing
about "both secrets in one place at one moment" was ever true of this case; the sentence
`certifiedBy` asserts was always establishable by the offline primary alone, from public
material handed to it after the card minted the subkey. **A `generate-on-card`
encrypt-only or authenticate-only subkey may name an offline `certifiedBy` primary.**

This does not give `certifiedBy` two meanings. It always names whichever primary's secret
signed this key's binding signature — that sentence never changes. What was already
purpose-dependent, since the very first paragraph above, is which piece of material has to
be physically present to make the sentence true: a sign-capable binding needs the subkey's
secret in the room because of the embedded backsig, and an encrypt/authenticate binding
never did. Refusing the encrypt/authenticate case anyway, to keep the field's *availability*
uniform across purposes, was importing a policy preference — never off the vault's own
certifying signature, even where nothing requires it — into a hard schema refusal. That is
the operator's tradeoff to make, per ADR-0038, not cryptid's to force by construction.

An operator loses nothing they did not already choose, for the case that stays refused.
`copy-to-card` mints the subkey in the vault under its primary and stages it onto the token,
and ADR-0065 records that it "never destroys the vault copy". Naming `generate-on-card` for
a *sign* subkey is the operator saying they prefer never-off-token to recoverable; this ADR
only makes the second consequence of that choice visible — the key is its own anchor, or it
is anchored by something already on the token
([ADR-0076](0076-an-on-card-keyset-is-one-certificate.md)), never by an offline primary
reaching across. An encrypt or authenticate subkey has no such tradeoff to make: it can be
`generate-on-card` (never off-token) and still named by the offline primary, at no cost.

The refusal that remains is an **evaluation-time** one in `modules/plugins/_schema/pgp.nix`,
beside ADR-0070's SIG-collision refusal and for its reason: the pair is a property of the
declaration, knowable with no token in hand, so the operator hears it from `nix` rather than
after plugging something in. It is scoped to sign-capable subkeys now, reading the same
purpose flag the schema already carries. `plugin_pgp/scope.py`'s existing refusals stay as
the defence-in-depth they already are.

`certifiedBy` keeps exactly one meaning. It remains the edge `plugin_pgp/mint.py` reads to
find whose secret signs a binding, and the `references` edge
([ADR-0040](0040-credential-references-are-typed-edges-a-plugin-declares.md)) that orders
minting so a subkey cannot precede its primary. What varies by recipe and purpose is the
primary's **residency requirement** — vault-resident always works for encrypt/authenticate,
co-resident on the same device only for a sign subkey minted on card — not the relationship
the field asserts.

**Considered:** letting the offline primary cross-certify the card's own certificate
instead, for the sign case — a third-party certification over its user ID rather than a
subkey binding. Rejected: it works with `sq` unmodified, but it makes `certifiedBy` mean a
subkey binding for encrypt/authenticate and a certificate-level third-party certification
for sign, a real two-meanings split unlike the one above. **Considered:** having cryptid
speak PSO:COMPUTE DIGITAL SIGNATURE itself to make the card author its own backsig, so a
sign subkey could be certified offline too. Rejected as the expensive branch to a
destination this ADR does not want to reach; nothing rules it out later if `sq` grows the
flag, or if the cost turns out worth paying. **Considered:** refusing `certifiedBy` on any
`generate-on-card` landing outright, flatly, for every purpose. Rejected — it would leave an
on-card keyset's non-sign subkeys with no declared edge to their primary at all for no
protocol reason, and composition would go back to being inferred from co-location, which
[ADR-0009](0009-composition-is-declared-not-inferred.md) forbids.
