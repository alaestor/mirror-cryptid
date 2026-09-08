# A landing is a first-class artifact, not a field on a credential

A credential's schema entry named the token it lived on with a single `device` field. That
field cannot say "this subkey is on my primary token and my backup token", and once it is
allowed to say so it has to say a great deal more: which slot on each, what touch policy
each slot was configured with, which fingerprint each token actually reports, and which
generation of the credential each token is carrying. Those are facts about the **pairing**
of a credential and a token, not about either half, and spreading them across parallel
lists hanging off a credential is the shape of bug this design keeps refusing.

A **landing** is therefore its own declared entity, at the schema's top level:

```nix
landings."alice/encrypt"."yubikey-primary" = {
  recipe = "copy-to-card";
  config.touchPolicy = "On";
};
landings."alice/encrypt"."yubikey-backup" = {
  recipe = "copy-to-card";
  config.touchPolicy = "On";
};
```

Keyed by the pair rather than by an operator-chosen name, so uniqueness is structural,
there is nothing to invent, and nothing can drift from what it describes. It is core's
vocabulary with a plugin-owned `config` inside it, the same layering a credential already
has ([schema.md](../.old/schema.md#schema-of-schemas-a-shared-core-plugin-owned-extensions)):
`recipe` and the key are core's; `slot`, `touchPolicy`, `application`, and `discoverable`
are the plugin's, in the applet's own words.

**Considered:** making `device` a list. Rejected — every per-token fact then becomes a
parallel list, and two lists of different lengths is a class of error the schema would have
introduced rather than caught. **Considered:** a second credential per token. Rejected —
one piece of material would then carry two names, and both would appear in a merged
recipients file as though they were different keys. **Considered:** putting it inside the
credential's `config`. Rejected on the strength of the consequences below: core validates a
`config` block's shape and reads nothing inside it, and a verb target core cannot read is
not a verb target.

## It has generations, and they move independently

A landing is an artifact in the ordinary sense — an output with declared inputs, in the
never-re-readable branch, at
`<class>/<type>/<credential>/<device>/<timestamp>@<N>/`. Which means each landing versions
on its own, and that is the property the model is built around rather than a side effect: a
credential rotated while its backup token sits in a drawer leaves that landing stale, and
the landing is re-applied later, on its own schedule, when the token is next in hand.

An operation that required every token present in order to rotate would make the safe
arrangement the inconvenient one. `probe` compares the fingerprint the token reports
against the credential's current generation, so staleness is observable without the stale
token being present in the same run that created it.

**A stale landing is a `verify` PROBLEM, not drift that self-heals.** The recorded-versus-
observed healing rule covers a cache disagreeing with its authority; a token carrying
generation `@3` of a credential now at `@4` is a real divergence needing a human decision,
and it must not read as healthy merely because both halves are internally consistent.

## It is the verb target for anything hardware

Because it is a declared artifact it is a verb target
([ADR-0042](../.old/adr/0042-any-declared-artifact-is-a-verb-target.md)), and for hardware it is *the*
target worth having. Proving the credential without proving the landing is exactly the
silent failure [ADR-0030](../.old/adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md)
describes: a subkey structurally present, correctly declared, and certified by the wrong
primary or written to the wrong slot. So `proof` runs against the landing, and
[ADR-0044](../.old/adr/0044-a-plugin-proof-gates-its-own-irreversible-apply.md)'s gate applies at that
granularity — a landing's `apply` commits only if the landing's proof succeeds.

It also gives [ADR-0055](0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md)'s
reset annotation something precise to name. Core enumerates the landings on the applet
being reset directly, rather than joining a credential's `device` field against the applet a
plugin's `describe` reports, and the annotation sharpens from applet-scoped to slot-scoped
wherever the applet has slots. Landing is itself destructive at that granularity — writing
PIV retired slot `82` destroys whatever was in slot 82 — and reports itself so, per
[ADR-0062](0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md).

## At most one landing may generate on the token

`generate-on-card` ([ADR-0065](../.old/adr/0065-origin-is-a-recipe-and-discoverability-is-a-parameter.md))
run twice does not deploy one credential to two tokens; it mints two different keys wearing
one name. That is representable in this schema, so it is refused at evaluation rather than
discovered on hardware, and the refusal carries its remedy: material that cannot leave a
token cannot be on two, so use `copy-to-card` and accept that a vault copy makes the
credential `offline`.

The corollary is that a `generate-on-card` credential has no vault artifact at all — its
public half is produced *by* its landing, and it is meaningless without one. Zero landings
is not an error; it is the ordinary unminted state. But `apply` on such a credential alone
can do nothing, and says so rather than succeeding vacuously.
