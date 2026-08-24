# Device secrets are vault-resident generative artifacts owned by the device plugin, not schema fields

A physical token's PIN, PUK, and management key don't fit the existing model: they
aren't a `Credential` (nothing is authenticated, signed, or encrypted on anyone's
behalf; the operator is authenticating to the device itself), and declaring them in the
schema would put secret material in Nix source, which no-lock-in already rules out for
cryptid's own state. We model them instead as a **device secret**: an artifact owned by
the device plugin, produced by that plugin's own provisioning step the first time a
token is set up. Setting a management key or PIN is generative in exactly the
artifact-model sense (hardware, consent, irreversible), so it reuses the generative
artifact's existing machinery wholesale — versioning as a generation, atomic commit,
"missing means ask, not regenerate" — rather than inventing a parallel mechanism. It
lives at `private/yubikey/<device-name>/`, the same plugin-name-keyed convention every
credential type's subdirectory already follows, and a dependent credential plugin's
`requires:` block resolves it from the open vault automatically after first
provisioning, instead of the operator re-entering it every session. **Considered:** a
separate device-provisioning subsystem outside cryptid's artifact model entirely.
Rejected — it would duplicate the generative/derived split, generation versioning, and
vault storage cryptid already has, and would leave device secrets and the credentials
that depend on them disconnected from each other for no benefit.
