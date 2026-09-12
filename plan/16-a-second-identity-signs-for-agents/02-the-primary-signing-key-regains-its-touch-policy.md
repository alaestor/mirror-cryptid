---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: todo
blocked-by:
  - "[[plan/16-a-second-identity-signs-for-agents/01-pgp-publishes-a-certification-mechanism]]"
---

The segment exists to buy back a security posture, and this is the task where the operator
actually collects it. Until the agent identity is minted and in use for commits, tightening
the primary's touch policy just breaks signing.

`.production-schema.nix` currently lands the primary's signing subkey with
`touchPolicy = "Off"` and a comment marking it as a deliberate, temporary weakening for
ergonomics. That comment is the debt this task pays off.

> [!CAUTION]
> Ordering matters and is not enforceable by the schema: agents must be signing with the
> delegate *before* the primary's policy tightens. Reversing the order locks the operator
> out of their own signing key mid-session.

# Tasks
- [ ] Land the agent identity in `.production-schema.nix`: the delegate primary, its
      host-resident signing subkey, and the `pgp-certify` output linking it to the primary
- [ ] Switch git signing over to the delegate for agent use, and confirm signatures verify
      against the certification chain rather than only against a locally-trusted key
- [ ] Raise the primary signing landing's `touchPolicy` off `Off`, and delete the
      `WARN(security)` comment rather than leaving it to describe a state that no longer
      holds
- [ ] Confirm the `sole-certifier` and `rotation-overdue` diagnostics say something sensible
      about a schema with two certification primaries
