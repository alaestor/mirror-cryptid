---
status: accepted
---

# Irreversible hardware policy requires local opt-in

An OpenPGP `Fixed` touch policy can be relaxed only by deleting the private key, so Cryptid refuses it unless the same landing sets `config.allowIrreversible = true`. `apply --yes` acknowledges the planned batch, not a permanent policy choice, and is not enough. Management secrets remain part of ordinary provisioning because a known value can be rotated, but the plan must state that losing an OpenPGP admin PIN or PIV management key forces a destructive applet reset.
