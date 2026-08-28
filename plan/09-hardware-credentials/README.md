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

A third deliverable arrives with them, carried as a follow-up since
[[plan/00-archive/01-grilling/README]] and now promoted to a task of its own:

- **The top-level usage guide.** What cryptid defends against, what it does not, and the
  operating environment it wants -- advertised up front rather than buried. This segment is
  the earliest honest moment for it, since before hardware lands the guide would describe an
  operating environment cryptid has never operated in.
  [[plan/09-hardware-credentials/07-the-usage-guide]]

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

## Settled by [[plan/09-hardware-credentials/01-grilling-landing-credentials-on-a-token]]

The grilling reached further than the segment anticipated: `credentials.<name>.device` was
not able to say "this subkey is on my primary *and* my backup token", and following that
through produced a new top-level entity. Inherited by every task below, not to be
relitigated:

- **A landing is a first-class artifact.** `landings.<credential>.<device>`, core's entity
  with a plugin-owned `config`, its own generations, its own verb targets and proof. Landings
  move independently; a stale one is a `verify` PROBLEM.
  ([[docs/adr/0064-a-landing-is-a-first-class-artifact|ADR-0064]])
- **Origin is a recipe, discoverability is a parameter.** `generate-on-card` vs
  `copy-to-card`; only `pgp` offers both; `copy-to-card` never disturbs the vault copy and
  makes the credential `offline`. At most one landing may generate on-card.
  ([[docs/adr/0065-origin-is-a-recipe-and-discoverability-is-a-parameter|ADR-0065]])
- **Touch policy is per landing**, in the applet's own vocabulary. No applet has an
  applet-wide touch setting; `provision.<applet>.touchPolicy` is gone.
  ([[docs/adr/0066-touch-policy-belongs-to-the-landing|ADR-0066]])
- **A stub is `secret`-class, and its absence is not a gap.** `pgp` has none.
  ([[docs/adr/0067-a-hardware-credentials-stub-is-secret-class|ADR-0067]])
- **`card-present:` is a serial assertion**, and core orders an invocation by (device,
  applet) to protect the PIN cache.
  ([[docs/adr/0068-card-present-is-a-serial-assertion-and-core-orders-by-applet|ADR-0068]])
- **`recovery` demoted to `meta.recovery`**: exposition only, checked by nothing. The
  compatibility guarantee comes from a group's recipe proof and only from there.

Ecosystem surveys the grilling argued from:
`__git-ignored-legacy-files/YubiKey SSH Key Management Research.json` and
`oct-status-example.json`.

> [!NOTE]
> Unblocks a deferred item in [[plan/07-hardware-simulation/06-the-virtual-reader]]: the
> PIV applet driven by `age-plugin-yubikey`, which is
> [[plan/09-hardware-credentials/04-age-on-the-piv-applet]]. Check it off there once that
> lands.

# Associated Tasks

%% LANDMARK %%
