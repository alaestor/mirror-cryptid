---
tags:
  - type/plan/segment
  - scope/pgp
  - scope/age
  - scope/ssh
blocked-by:
  - "[[plan/06-ssh-and-the-plugin-contract]]"
  - "[[plan/08-yubikey-device-and-provisioning]]"
---

Land credentials on a token. Three plugins, three applets, three sets of mechanics that
[`docs/plugins.md`](../../docs/plugins.md) says deliberately share nothing worth
abstracting over:

- **`pgp`** -- sign / encrypt / auth subkeys bound to the OpenPGP applet via `oct`.
  This is also where `proof` finally means something for PGP: subkey certification by the
  primary, per
  [ADR-0030](../../docs/adr/0030-pgps-proof-is-subkey-certification-not-a-break-glass-pairing.md).
- **`age`** -- a resident key on the PIV applet via `age-plugin-yubikey`, paired with the
  vault-resident break-glass key `protocol.md` requires, under the algorithm-compatibility
  rule the group policy enforces.
- **`ssh`** -- a FIDO2 resident key (`ssh-keygen -sk`), with its own break-glass story per
  [ADR-0008](../../docs/adr/0008-ssh-breakglass-for-independent-revocability.md).

Two cross-cutting pieces arrive with them:

- **`requires:` satisfaction.** A credential plugin declares what it needs from a device
  ("the OpenPGP applet, admin PIN, one touch"); something has to resolve those declarations
  against the inventory and the secrets file that [[plan/08-yubikey-device-and-provisioning]]
  produces. This is the mechanism that keeps the device plugin from becoming a hub.
- **Touch batching.** The operator-facing consequence of all of the above: an operation
  that needs seven touches should say so before it starts, and count them off. The legacy
  drumbeat.

Every plugin in this segment goes through the conformance harness from
[[plan/06-ssh-and-the-plugin-contract]], and every one of them is tested against whatever
[[plan/07-hardware-simulation]] concluded a double may prove -- with touch enforcement
sitting on the uncoverable list unless that grilling found a way.

> [!NOTE]
> Carried follow-up, from [[plan/01-grilling/README]] via
> [[plan/02-walking-skeleton/README]]: the top-level usage guide advertising cryptid's
> strengths and weaknesses up front is still unwritten, and
> [`docs/threat-model.md`](../../docs/threat-model.md)'s plaintext-exposure risk still
> holds a placeholder pointer to it. This segment is the earliest honest moment to write
> it -- before hardware lands, the guide would be advertising an operating environment
> cryptid has never actually operated in. Still not a task; promote it to one when the
> segment is planned out.

## Inherited from [[plan/07-hardware-simulation]]

- **FIDO2 applet state is uncoverable.** The only non-browser CTAP2 double is beta,
  unpackaged, and presents a virtual USB device, so `ssh`'s resident-key path gets tier-one
  recording stand-ins and nothing else. Revisit only if this segment turns out to need a
  claim tier one cannot support.
  ([[docs/adr/0052-simulated-hardware-is-layered-at-the-applet-boundary|ADR-0052]])
- **Landing is orthogonal to provisioning.** A credential here may target an applet cryptid
  does not provision; the PIN is then an operator interaction, announced in the drumbeat
  alongside touches, and delivered by descriptor exactly as a vault-resolved one is. The
  `requires:` vocabulary gains no term for it.
  ([[docs/adr/0054-applet-provisioning-is-declared-by-presence|ADR-0054]])

> [!NOTE]
> Unblocks a deferred item in [[plan/07-hardware-simulation/03-the-applet-rig]]: "Package a
> PIV applet and drive it with `age-plugin-yubikey`", which needs the age hardware path
> this segment builds. Check it off there once that lands.

# Associated Tasks

%% LANDMARK %%
