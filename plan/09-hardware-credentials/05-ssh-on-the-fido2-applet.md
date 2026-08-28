---
tags:
  - type/plan/task
  - scope/ssh
status: doing
blocked-by:
  - "[[plan/09-hardware-credentials/02-landings-in-schema-and-core]]"
---

A FIDO2-backed SSH key via `ssh-keygen -sk`. The narrowest of the three plugins and the one
with the least coverage available.

> [!CAUTION]
> **FIDO2 applet state is uncoverable.** The only non-browser CTAP2 double is beta,
> unpackaged, and presents a virtual USB device, so this path gets tier-one recording
> stand-ins and nothing else
> ([ADR-0052](../../docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md)).
> Do not extend the tier-two rig for this; if a claim here turns out to need tier two, that
> is a finding worth reopening ADR-0052 for, not a thing to quietly build.

`ssh` is the only credential type where **discoverability** is a choice, and it is
load-bearing: `-O resident` puts the credential handle on the authenticator so
`ssh-keygen -K` can retrieve it, and without it the stub on disk is the only copy of the
handle -- losing it makes the key unreachable with the token in hand. `recover` has to say
so.

`-O verify-required` is a PIN per signature, not a touch. Keep it distinct from touch
policy in the announcement, or the drumbeat lies about what the operator is about to spend.

# Tasks
- [x] Publish `generate-on-card` in the ssh schema module; FIDO2 cannot import
- [x] Landing `config`: `discoverable`, `application` (validated to begin with `ssh:`),
      `verifyRequired`, `touchRequired` -- all mandatory, no defaults
- [x] `apply`: `ssh-keygen -t ed25519-sk` with the declared options; the handle file
      committed as a `secret`-class stub
- [x] `probe` against the public half, and `exists: null` rather than a prompt where the
      token cannot be read
- [x] `proof` for a landing: sign with the token, verify against the public half
- [ ] The break-glass credential per
      [ADR-0008](../../docs/adr/0008-ssh-breakglass-for-independent-revocability.md), linked
      by `meta.recovery` and **not** grouped under `mutually-encryptable` -- `ssh` publishes
      `grant-usable`, and the encryption question is unanswerable rather than false
- [ ] Tier-one recording stand-ins only
- [ ] Through the conformance harness
