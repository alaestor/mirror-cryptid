---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: dropped
blocked-by:
  - "[[plan/16-a-second-identity-signs-for-agents/01-pgp-publishes-a-certification-mechanism]]"
---

The PGP delegate route was abandoned in favor of an SSH signing CA on PIV. The production
prototype no longer declares the delegate or its certification output, and its primary PGP
signing landing now requires touch. The unchecked delegate steps below are historical, not
work awaiting execution.

The segment exists to buy back a security posture, and this is the task where the operator
actually collects it. Until the agent identity is minted and in use for commits, tightening
the primary's touch policy just breaks signing.

`.production-schema.nix` currently lands the primary's signing subkey with
`touchPolicy = "Off"` and a comment marking it as a deliberate, temporary weakening for
ergonomics. That comment is the debt this task pays off.

> [!NOTE]
> Ordering matters and is not enforceable by the schema: agents should be signing with the
> delegate *before* the primary's policy tightens. Getting it backwards is an annoyance
> rather than a lockout -- `On` and `Cached` are both reversible, and a present operator can
> simply touch the token -- but the failure mode for an *unattended* agent is a block on
> pinentry until it times out, not a clean refusal. See
> [[04-the-schema-accepts-an-irreversible-touch-policy]] for the one value that is genuinely
> one-way.

# Tasks
- [x] Land the agent identity in `.production-schema.nix`: the delegate primary, its
      host-resident signing subkey, and the `pgp-certify` output linking it to the primary
- [ ] Switch git signing over to the delegate for agent use, and confirm signatures verify
      against the certification chain rather than only against a locally-trusted key
- [ ] Upload the delegate's certificate to the forge in its own right, with a user ID whose
      email is verified on the account. A forge matches a signature's key ID against the
      keys registered to an account and does not evaluate certifications, so the primary's
      vouching for the delegate does not make the forge accept it -- both certificates have
      to be present, and the certification earns offline verifiability instead
- [ ] Raise the primary signing landing's `touchPolicy` off `Off`, and delete the
      `WARN(security)` comment rather than leaving it to describe a state that no longer
      holds
- [x] Confirm the `sole-certifier` and `rotation-overdue` diagnostics say something sensible
      about a schema with two certification primaries. `sole-certifier` emits nothing: it is
      scoped to `hardware`-exposure primaries, and both of these are `offline`, so a second
      certifier neither triggers it nor suppresses a warning that was wanted.
      `rotation-overdue` reports each credential `ok` and within its 13mo cadence, including
      the delegate's, now that a passing check is no longer levelled by
      `settings.diagnostics`
- [ ] The production schema rehearses unmodified -- blocked: its ssh landing sets
      `verifyRequired = true`, which no harness can answer yet
      ([[plan/15-simulation-closes-on-hardware/09-the-harness-answers-a-fido2-pin]]).
      Until then the rehearsal needs that one value flipped by hand, so the landing's PIN
      behaviour is the only part of the schema going unproven
