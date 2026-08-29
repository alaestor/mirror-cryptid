# An on-card keyset is one certificate, minted by the primary's landing, on a token cryptid shares

`plugin_pgp/landing.py`'s docstring carries a working resolution marked "Provisional, not
yet an ADR", and `plan/09-hardware-credentials/03-pgp-on-the-openpgp-applet.md` carries the
`[!CAUTION]` behind it. Both exist because `oct admin generate` mints the SIG slot on every
invocation with nothing to suppress it, while the schema models SIG, DEC, and AUT as three
independent credentials with three independent landings — so a second purpose's `apply`
could destroy a first purpose's key as a side effect nobody asked for. The resolution was to
generate *jointly*, correlating the landings that belong to one keyset by matching `userids`,
and to report the remaining hazard `destructive`. This ADR replaces it.

**What `oct admin generate` produces is one certificate, and the schema should say so.** It
takes `--userid`, mints the SIG-slot key as a certification primary bearing those user IDs,
and mints DEC and AUT as that primary's subkeys — a complete, internally valid certificate,
confirmed by `gpg --check-sigs` reporting three good signatures against the hardware double.
So the keyset's primary is an ordinary declared credential of `hardware` exposure with its
own landing, and the subkeys name it through `certifiedBy`, whose residency requirement for
this recipe is co-residence on that same device
([ADR-0075](0075-certifiedby-is-a-vault-residency-claim.md)). Correlation by matching
`userids` retires with it: inferring composition from string equality is what
[ADR-0009](0009-composition-is-declared-not-inferred.md) forbids, and two unrelated
credentials sharing a user ID would have merged silently.

`plugin_pgp/landing.py` presently refuses to land a `certification` credential — "this plugin
lands only sign/encrypt/authenticate subkeys, never the certification primary itself". That
inverts here, and it is the primary's landing that is now the only thing which may call
`generate`. It is the only landing that *can*: `--userid` is the primary's field, and
`--no-dec` / `--no-aut` follow from which subkey credentials name this primary and land on
this device. A subkey landing runs no `oct admin generate` at all; it observes the slot
populated by the keyset it is a declared member of and commits its own generation record.
Core's dependency graph already sequences this, because `certifiedBy` is a `references` edge.

That is what makes the hazard disappear rather than be confirmed. Under the provisional
design a subkey's `apply` could remint SIG and the defence was `destructive`
([ADR-0062](0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md)) plus
core's confirmation gate; here no subkey landing calls `generate`, so there is no step at
which it could happen — the same move ADR-0070 made for the SIG collision, and for the same
reason. The keyset also becomes one operation under
[ADR-0011](0011-irreversible-operations-commit-atomically.md) instead of three interacting
ones.

## The token is shared, and cryptid is a guest on it

A slot populated with no record here is **not** a defect. A token may carry keys from before
cryptid, or from another tool, or for a purpose cryptid was never told about, exactly as a
PIV applet's slots may. Cryptid adopts a populated slot belonging to a declared landing —
committed as that landing's own generation without touching the card, because `oct` was not
necessarily what put it there and re-minting to "confirm" it would be the destruction this
whole area exists to avoid. Material in a slot nobody declared is simply reported: `verify`
emits **`undeclared-on-card-key`**, defaulting to `info` and levelled by the operator per
[ADR-0073](0073-diagnostics-are-named-and-levelled-individually-by-the-operator.md). It is
inventory, not a warning — a statement that here is material cryptid did not put here and
will not touch. The name is unprefixed, like `sole-certifier` and unlike `pgp-landing-*`,
because the fact is about sharing an applet and is not PGP's alone.

**Cryptid refuses to overwrite what it did not make.** If a slot the primary's `generate`
would write is populated and has no record here, `apply` refuses, and the message names the
remedy: reprovision the applet, which
[ADR-0056](0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md)
already makes a declared wipe. **Considered:** reporting it `destructive` and letting the
confirmation gate stand. Rejected — a prompt asks the operator to say yes to a summary of
something cryptid can only describe as a key it cannot identify, which is a weak bar for
irreversible destruction. Requiring the wipe makes the explicit act a *declaration*, legible
in the schema and reviewable before anything is plugged in. **Considered:** deriving
`--no-dec` / `--no-aut` from card state so an occupied slot is never written. Rejected: it
silently produces a keyset different from the declared one, which is the silent-failure mode
[ADR-0030](0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md) named
`proof` for.

## A signing subkey cannot be generated on card, and that is the applet's doing

The SIG slot holds the keyset's primary, so `purpose = "signing"` with a `generate-on-card`
landing is unrepresentable — ADR-0070 already refused the collision, and this is the reason
underneath it. Never-off-token signing under a declared identity is therefore not available
on the OpenPGP applet through `oct`; the refusal names `copy-to-card` as the remedy and the
trade it implies. This is an applet limitation surfacing, not cryptid choosing an operator's
threat model, and an operator who wants it can always give the signing key its own token,
where it is its own keyset's primary. **Considered:** letting the keyset's primary be
declared `purpose = "signing"`, which is materially what the card's SIG key is. Rejected —
ADR-0070 settled that a primary that also signs is a different credential wearing the same
name.
