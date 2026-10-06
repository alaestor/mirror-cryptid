---
tags:
  - type/plan/task
  - scope/plugin/pgp
status: done
blocked-by: []
---

OpenPGP `Fixed` touch policy requires touch for every private-key operation and cannot be
disabled without deleting that private key. An OpenPGP applet reset also clears it because
the reset deletes every key in the applet. Yubico documents `Cached-Fixed` with the same
property, but Cryptid does not expose that value.

Sources: [YubiKey Manager OpenPGP commands](https://docs.yubico.com/software/yubikey/tools/ykman/OpenPGP_Commands.html)
and [Yubico's PIV management-key guidance](https://docs.yubico.com/yesdk/users-manual/application-piv/pin-puk-mgmt-key.html).

PIV does not share this setting. Its `cached` touch policy is not permanent. The nearby
PIV management key is different again: Cryptid can rotate it while the current value is
known, but losing it leaves a destructive PIV reset as the recovery path.

The schema now refuses `touchPolicy = "Fixed"` unless that landing also sets
`config.allowIrreversible = true`. This local acknowledgement is separate from `apply
--yes`, which confirms one execution rather than accepting a permanent policy. Plans that
change an OpenPGP admin PIN or PIV management key state what losing it would destroy.

# Tasks

- [x] Confirm `Fixed` semantics against Yubico's `ykman` documentation
- [x] Check PIV for an equivalent permanent touch policy
- [x] Require an off-by-default acknowledgement on each `Fixed` landing
- [x] Name destructive recovery when provisioning management secrets
