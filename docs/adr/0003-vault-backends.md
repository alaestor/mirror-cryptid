---
status: accepted
---

# Vault backends share a core interface

The selected `vault.provider` chooses a backend that implements initialization, opening, closing, status, rekeying, and recovery instructions. Core operates on the opened private directory, not a backend-specific mount or container. This keeps LUKS and age-tarball implementations interchangeable within Cryptid-owned state.
