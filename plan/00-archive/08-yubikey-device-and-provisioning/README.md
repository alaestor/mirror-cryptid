---
tags:
  - type/plan/segment
  - scope/yubikey
blocked-by:
  - "[[plan/00-archive/07-hardware-simulation]]"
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
on an applet is [[plan/00-archive/09-hardware-credentials]].

Blocked on [[plan/00-archive/07-hardware-simulation]] for a reason that is not schedule pressure:
this is the code whose bugs brick tokens, and it is also the code the survey suggests is
hardest to fake. If the simulation grilling concludes the device lifecycle cannot be
covered, that conclusion changes how this segment is built and tested, not just when.

## Settled by [[plan/00-archive/07-hardware-simulation]], not to be relitigated

That grilling reached into this segment's territory, because the harness could not state
what it proves without knowing what a provisioned token is. Inherited:

- **Provisioning is declared per applet, by presence.** `devices.<name>.provision.<applet>`;
  omission is the instruction not to provision, and there is no `false`. An empty block is
  refused. ([[docs/adr/0054-applet-provisioning-is-declared-by-presence|ADR-0054]])
- **PIN provenance follows and is not declared twice.** Provisioned applet: PINs from the
  vault, and a pinentry prompt is a failure. Unprovisioned: every PIN is an operator
  interaction, delivered onward by descriptor identically.
- **Landing a credential is orthogonal to provisioning the applet**, which is what keeps
  this segment from becoming the hub.
- **Cryptid touches only what it was told to touch**: applet-scoped resets, transports
  disabled by explicit enumeration, and `plan` naming per applet what each step destroys.
  ([[docs/adr/0055-cryptid-touches-only-the-applets-it-was-told-to-touch|ADR-0055]])
- **The Yubico boundary is written down** in `docs/tooling.md`. `oct` administers any
  OpenPGP card; only retry counters, transport config, `piv`/`fido reset`, serial, and
  attestation need `ykman`. Prefer the applet-standard tool wherever it can do the job.

What remains for this segment's own grilling is everything else on
[[plan/00-archive/08-yubikey-device-and-provisioning/01-grilling-declarative-provisioning-and-the-secrets-file]]:
the verb contract for a device, what `plan` says, the secrets file, rotation, and partial
failure.

> [!NOTE]
> Unblocks a deferred item in [[plan/00-archive/07-hardware-simulation/02-the-recording-stand-ins]]:
> the provisioning claims the tier-one stand-ins exist to prove need a device plugin to
> exercise. [[plan/00-archive/08-yubikey-device-and-provisioning/03-the-device-plugin]] carries the
> reverse pointer; check it off there once that lands.

# Associated Tasks

%% LANDMARK %%
