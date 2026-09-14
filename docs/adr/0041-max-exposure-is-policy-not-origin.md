---
status: accepted
---

# Maximum exposure is policy, not origin

`policy.maxExposure` records the furthest reach the operator permits for private material. It does not describe where material originated, where it currently resides, or whether a device permits extraction. A landing recipe alone declares origin: `generate-on-card` mints private material on the device, while `copy-to-card` consumes a vault private artifact. Rules may reject a recipe that exceeds policy, but dispatch must not choose work from policy. This supersedes ADR-0037 only where that decision called a vault-minted credential copied to hardware `offline`; its collision and diagnostic decisions remain active.
