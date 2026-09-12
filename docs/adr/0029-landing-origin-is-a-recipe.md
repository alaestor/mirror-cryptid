---
status: accepted
---

# A landing's origin is a recipe, and its discoverability is a parameter

Origin and discoverability look alike and are different concerns, so `pgp` publishes `generate-on-card` and `copy-to-card` as recipes and the operator selects one, because material that never existed off the token cannot be recovered or deployed twice while copied material can be both, and neither answer is right in general. `age` and `ssh` publish only `generate-on-card`, since FIDO2 cannot import at all and `age-plugin-yubikey` exposes no operation to do so. Discoverability changes a flag on the same generating command rather than the inputs or the outputs, so it is a parameter in the landing's config rather than a recipe of its own.
