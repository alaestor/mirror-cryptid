---
status: accepted
---

# A landing's origin is a recipe, and its discoverability is a parameter

Origin and discoverability look alike and are different concerns. `pgp` publishes `generate-on-card` and `copy-to-card` as recipes. The operator selects one because material minted on the token cannot be recovered or deployed twice, while vault-minted material can. `age` publishes only `generate-on-card`: `age-plugin-yubikey` has no import operation. SSH uses `generate-on-card` for FIDO2, which cannot import a private key, and `copy-to-piv` for PIV key import. Discoverability changes a flag on the generating command, not its inputs or outputs, so it belongs in the landing config rather than a separate recipe.
