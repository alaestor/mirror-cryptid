---
tags:
  - type/plan/task
  - scope/plugin/ssh
status: done
blocked-by: []
---

An ssh landing that sets `config.verifyRequired = true` cannot be applied against the
hardware double. `ssh-keygen -t ed25519-sk -O verify-required` needs the FIDO2 PIN before
it can build a credential, finds no tty, and shells out to `ssh_askpass`, which is not on
the harness's PATH. The retries exhaust and the apply dies on `Too many incorrect PINs`.

Both shipped ssh fixtures work around it by setting `verifyRequired = false`, so the PIN
path of the landing has never run anywhere.

The gap is on the client side only. `hardware-double/responder/ctap.py` already implements
`clientPin`, validates the offered hash against a simulated PIN, and answers
`PIN_REQUIRED`, `PIN_INVALID`, and `PIN_AUTH_INVALID`; `MakeCredential` checks `pin_auth`
and refuses without it. The token half of the exchange is complete and untested.

Cryptid itself is not the place to fix this. `plugin_ssh.landing` builds the `ssh-keygen`
argv and deliberately never touches the environment, because on real hardware the FIDO2 PIN
is the operator's to type at the terminal and not a value cryptid holds. Teaching it
otherwise to satisfy a test would be the test dictating the design. The environment belongs
to the harness that stands in for the operator.

> [!NOTE]
> A helper that answers unconditionally proves nothing -- it would pass just as well against
> a responder that ignored the PIN entirely. The refusal case is what gives the success case
> meaning, so a wrong PIN has to be seen to fail.

# Tasks
- [x] Answer the double's simulated PIN from the `schema-simulated` harness, via
      `SSH_ASKPASS` and `SSH_ASKPASS_REQUIRE=force`
- [x] Raise `verifyRequired` to `true` in `tests/schema/valid/landing-ssh.nix`, which exists
      to exercise the landing vocabulary, and confirm it applies
- [x] Prove the refusal: a wrong PIN fails the apply rather than passing unnoticed
- [x] Confirm `.production-schema.nix` rehearses against the double with no hand-edit to its
      ssh landing

> [!NOTE]
> Unblocks a deferred item in
> [[plan/16-a-second-identity-signs-for-agents/02-the-primary-signing-key-regains-its-touch-policy]]:
> "the production schema rehearses unmodified". Check it off there once this task covers the
> same ground.
