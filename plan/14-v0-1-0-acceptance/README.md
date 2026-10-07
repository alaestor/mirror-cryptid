---
tags:
  - type/plan/segment
  - scope/core
blocked-by: []
---

# Live hardware acceptance

The full production-derived schema has run on secondary YubiKey `33205814` in a
disposable `age-tarball` vault. Bare `proof` passed every applicable operation. The
[run record](02-live-fire-on-real-hardware.md) names the failures, retries, and limits.

This establishes one physical-token run, not general production readiness. LUKS and
strict touch enforcement were not tested, and migration remains a separate decision.

# Associated Tasks
