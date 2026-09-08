# Device secrets are vault-resident artifacts owned by the device plugin, not schema fields

> **Amended by [ADR-0057](0057-device-secrets-are-per-applet-with-a-derived-per-device-materialization.md).**
> This ADR put device secrets inside the artifact model and left their granularity open.
> Provisioning is declared per applet ([ADR-0054](0054-applet-provisioning-is-declared-by-presence.md)),
> so each applet's secrets are their own artifact and the single operator-facing file is a
> materialization over them; `private/yubikey/<device-name>/` remains the root, with the
> per-applet artifacts beneath it. "The first time a token is set up" is likewise no longer
> the only time — [ADR-0056](0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md)
> makes provisioning a repeatable wipe. The decision itself — class, versioning, atomic
> commit, "missing means ask, not regenerate" — stands unchanged.

A physical token's PIN, PUK, and management key don't fit the existing model: they
aren't a `Credential` (nothing is authenticated, signed, or encrypted on anyone's
behalf; the operator is authenticating to the device itself), and declaring them in the
schema would put secret material in Nix source, which no-lock-in already rules out for
cryptid's own state. We model them instead as a **device secret**: an artifact owned by
the device plugin, produced by that plugin's own provisioning step the first time a
token is set up. Setting a management key or PIN consumes entropy and a hardware
interaction the operator consents to, and so can never be reproduced — it reuses the
machinery cryptid already has for that case wholesale, versioning as a generation, atomic
commit, "missing means ask, not regenerate", rather than inventing a parallel mechanism. It
lives at `private/yubikey/<device-name>/`, the same plugin-name-keyed convention every
credential type's subdirectory already follows, and a dependent credential plugin's
`requires:` block resolves it from the open vault automatically after first
provisioning, instead of the operator re-entering it every session. **Considered:** a
separate device-provisioning subsystem outside cryptid's artifact model entirely.
Rejected — it would duplicate the dependency graph, generation versioning, and vault
storage cryptid already has, and would leave device secrets and the credentials that
depend on them disconnected from each other for no benefit.
