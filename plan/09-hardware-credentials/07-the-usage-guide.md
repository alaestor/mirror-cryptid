---
tags:
  - type/plan/task
  - scope/docs
status: todo
blocked-by:
  - "[[plan/09-hardware-credentials/03-pgp-on-the-openpgp-applet]]"
  - "[[plan/09-hardware-credentials/04-age-on-the-piv-applet]]"
  - "[[plan/09-hardware-credentials/05-ssh-on-the-fido2-applet]]"
---

The top-level guide that advertises cryptid's strengths and weaknesses up front: the
recommended operating environment, and what it does and does not defend against. Carried
as a follow-up since [[plan/00-archive/01-grilling/README]] and promoted here because this
is the segment that makes it honest -- written any earlier, it would describe an operating
environment cryptid has never actually operated in.

It has a waiting consumer.
[`docs/threat-model.md`](../../docs/threat-model.md)'s "plaintext exposure during
operation" risk names its mitigations (offline and ephemeral environments, short sessions,
derived tool state on tmpfs) and then defers the operational guidance to a document that
does not exist, holding a placeholder pointer in the meantime. That pointer is the
acceptance test: the risk entry stops deferring and starts linking.

This is the last thing in the segment, not the first. The guide describes hardware
operation, so it is written once the three plugins land and the touch drumbeat has a real
shape -- otherwise it advertises a plan rather than a behaviour.

> [!NOTE]
> Not a documentation-reconciliation task. [[plan/10-documentation-reconciliation]] reviews
> prose that exists against a tree that moved; this writes a document that has never
> existed, against behaviour that will be new. Keeping them apart also keeps 10 a review
> rather than a review plus an authoring job.

# Tasks
- [ ] Write the guide: recommended operating environment, the threat model in operator
      terms, and what cryptid explicitly does not defend against
- [ ] Replace `docs/threat-model.md`'s placeholder pointer with a real one
- [ ] Check the carried follow-up off in [[plan/00-archive/01-grilling/README]]'s note
- [ ] `plan/07-hardware-simulation/01-grilling-hardware-test-doubles.md` names a list this
      guide should probably carry: "What is recorded as uncoverable? Touch, attestation
      against Yubico's roots, real entropy, and firmware behaviour... this list belongs in
      `docs/`" -- that never landed anywhere. Found while chasing
      [[plan/09-hardware-credentials/08-landing-verbs-through-the-conformance-harness]]'s
      live-fire results against the double (`conformance-simulated`): `pgp-landing.json`'s
      `apply`/`export` fail there because the OpenPGP applet responder has no touch/User
      Interaction Flag support at all -- an accepted, deliberate gap
      (`01-grilling-hardware-test-doubles.md`'s own "the user has accepted that touch
      policy cannot be simulated by the applet route"), not a bug, but a reader hitting
      that failure with nothing in `docs/` naming it as expected has no way to tell the
      two apart. Worth folding into this guide's "what cryptid explicitly does not defend
      against" section, or a sibling note near it -- not necessarily its own task
