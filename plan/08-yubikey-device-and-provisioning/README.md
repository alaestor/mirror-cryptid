---
tags:
  - type/plan/segment
  - scope/yubikey
blocked-by:
  - "[[plan/07-hardware-simulation]]"
---

The `yubikey` device plugin, and with it the milestone the legacy scripts never reached:
**declarative provisioning**. Today an operator resets and configures a token by running
`yubi-reset` and answering it. The end state is that the token's intended configuration is
*declared* -- in the schema's device inventory -- and cryptid brings the token to it, the
same way it brings credentials to their declared state.

Scope, per [`docs/plugins.md`](../../docs/plugins.md):

- **Device lifecycle.** Reset, PIN/PUK/management-key policy, touch policy, retry
  counters, attestation, serial enumeration. The legacy `yubi-reset` and friends.
- **Device inventory.** One public record per token -- name, serial, purpose -- that a
  credential's `device = "yubikey-primary"` field references.
- **Device secrets.** PIN, PUK, management key: vault-resident artifacts owned by this
  plugin, produced by its own provisioning step, versioned as generations, per
  [ADR-0019](../../docs/adr/0019-device-secrets-are-vault-resident-artifacts.md).
- **The secrets file.** A materialised, machine-readable view of a token's device secrets
  -- the legacy `yubicodes.env`, done properly. Written when provisioning mints them, and
  read back as the source every later YubiKey operation resolves its PINs from.

The design trap `plugins.md` names is the one to keep watching: **a device plugin must not
be a hub that knows about every credential type.** Nothing in this segment knows what age
is. Credential plugins declare dependencies on device *capabilities*; landing credentials
on an applet is [[plan/09-hardware-credentials]].

Blocked on [[plan/07-hardware-simulation]] for a reason that is not schedule pressure:
this is the code whose bugs brick tokens, and it is also the code the survey suggests is
hardest to fake. If the simulation grilling concludes the device lifecycle cannot be
covered, that conclusion changes how this segment is built and tested, not just when.

# Associated Tasks

%% LANDMARK %%
