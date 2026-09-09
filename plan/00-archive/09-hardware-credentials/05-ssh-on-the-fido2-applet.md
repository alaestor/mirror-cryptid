---
tags:
  - type/plan/task
  - scope/ssh
status: done
blocked-by:
  - "[[plan/00-archive/09-hardware-credentials/02-landings-in-schema-and-core]]"
---

A FIDO2-backed SSH key via `ssh-keygen -sk`. The narrowest of the three plugins and the one
with the least coverage available.

> [!NOTE]
> **This task's caution is spent, and its reasoning was struck.** It read "FIDO2 applet
> state is uncoverable ... do not extend the tier-two rig for this; if a claim here turns
> out to need tier two, that is a finding worth reopening ADR-0052 for, not a thing to
> quietly build." That reopening happened, and found the exclusion to be a defect rather
> than a judgement call: it mistook CTAP-over-USB-HID for the whole protocol, when CTAP2's
> contactless binding is ISO 7816 over PC/SC -- the transport tier two already runs on. See
> [ADR-0052](../../docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary.md)'s
> FIDO2 amendment, and
> [[plan/00-archive/07-hardware-simulation/16-the-fido2-responder-answers-ctap2]], which is that work
> filed in the open. What this task shipped is unaffected -- tier-one stand-ins were the
> right coverage at the time, and remain correct as far as they go.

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
- [x] The break-glass credential per
      [ADR-0008](../../docs/adr/0008-ssh-breakglass-for-independent-revocability.md), linked
      by `meta.recovery` and **not** grouped under `mutually-encryptable` -- `ssh` publishes
      `grant-usable`, and the encryption question is unanswerable rather than false
- [x] Tier-one recording stand-ins only -- correct when shipped; no longer the ceiling, per
      the note above.
