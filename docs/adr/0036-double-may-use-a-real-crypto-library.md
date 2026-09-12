---
status: accepted
---

# The hardware double may depend on a real crypto library

An earlier decision refused the double any crypto dependency and chose hand-rolled, non-constant-time P-256 arithmetic instead, which was the wrong trade: a security key simulator is exactly the component that warrants a vetted dependency, and the alternative was a growing pile of hand-rolled primitives justified by a zero-dependency rule that was never load-bearing for the double. `hardware-double/` may depend on `cryptography` for key generation and signing, while `src/cryptid/` keeps no dependencies, since that rule was always about core. The library is never importable from `src/cryptid/`, and the hand-rolled 3DES is grandfathered rather than a precedent.
