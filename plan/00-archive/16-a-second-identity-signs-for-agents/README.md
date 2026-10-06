---
tags:
  - type/plan/segment
  - scope/plugin/pgp
blocked-by: []
---

# A second identity signs for agents

This segment records the PGP delegate proposal and the experiments behind it. The operator
chose an SSH signing CA on PIV instead. Task 02 was dropped; its checklist is historical.

## The problem

Git signing currently happens through the OpenPGP applet's SIG slot, holding a subkey of
the operator's primary identity. The PIN is entered once per host session, and everything
afterwards signs freely.

That single arrangement is doing two jobs badly at once.

**It caps the security posture of the primary identity.** The posture the operator wants for
their own signature is a frequent touch requirement -- a physical act per signature. They
cannot have it, because agents commit too, and an agent cannot press a key. So the touch
policy is weakened to suit the least-trusted user of the slot, and the human's signature
inherits that weakening.

**It conflates two actors.** Every signature reads as the operator personally, whether they
wrote the commit or an agent did. There is no way, after the fact, to tell which. Both
problems have the same root: one identity is being asked to represent two actors with
different trust levels and different physical capabilities.

## The shape of the answer

A second certifying identity, distinct from the primary, whose subkeys agents sign with.
The primary vouches for it publicly, so the delegation is verifiable rather than asserted.
The human's own signing key then goes back to whatever touch policy the operator actually
wants, because nothing automated depends on it any more.

The delegate's signing subkeys live on the host and rotate frequently. Their exposure is
bounded by time and by revocability rather than by hardware, which is the correct trade for
a key whose entire purpose is to be usable without a human present.

## What "done" looks like

1. The operator can declare a second `certification` primary and agent signing subkeys
   under it. **Already true** -- see `tests/schema/valid/pgp-agent-identity.nix`, which
   evaluates against the schema as it stands today.
2. The operator can declare the certification that links the two identities, and cryptid
   mints it as a public artifact. **Done** -- `pgp-certify`, task 01.
3. The production schema carries the arrangement, and the primary's own signing landing
   takes a strict touch policy.

## Decisions already made

**The link between the identities is a mechanism, not a credential field.** `certifiedBy`
binds a subkey to its own primary. One primary vouching for another is a third-party
certification: a different relation, a separately-minted artifact with its own lifecycle,
and public rather than secret. That is exactly the shape `pgp-revoke` and `pgp-paperkey`
already have, and ADR-0080 already settled the precedent that an artifact minted once,
later, and deliberately is a mechanism rather than a role.

**The delegate certifier is vault-resident, not hardware-resident.** Settled, and recorded
as ADR-0010. The route that would have put it on the token's PIV applet was tested rather
than argued about; see [[05-the-piv-route-is-under-test]] for what was measured and
[[03-the-piv-certifier-is-not-built]] for the reasoning it replaced. The short version: the
one host setting that reaches PIV takes the OpenPGP applet away from `gpg`, so a hardware
home for the delegate costs the operator the applet their primary identity lives on.

**Cryptid mints the delegate's subkeys; they are not created imperatively on the host.**
This is what makes vault residency cheap rather than merely acceptable. Rotation is a
vault unlock and one `cryptid apply`, so the extractability of a vault-resident certifier
is bounded by a cadence cryptid enforces, rather than by how often the operator feels like
running `gpg` by hand.

**The certification linking the identities is wanted even though nothing requires it.**
Forges verify signatures by matching key IDs against registered keys and never consult a
web of trust, so the delegate would be accepted at the forge with no certification at all.
The linkage is kept because it makes the delegation verifiable offline and independent of
any one forge's key registry, which is what makes revoking it meaningful rather than
administrative.

**The delegate is a full identity with its own user ID, not an anonymous key.** The point is
that a verifier can tell the two actors apart; an unnamed key would defeat that.

**A certification is proved by authenticating its binding, not by the tool's exit code.**
`sq` reports a certificate's certifications without verifying them, and exits zero when
there are none, so proof runs `sq pki authenticate` against a keyring holding only the
certifier and the certification, with the certifier as the sole trust root. Anything weaker
would pass against the delegate's own uncertified certificate, which differs from a real
certification only by the signature.

# Associated Tasks
