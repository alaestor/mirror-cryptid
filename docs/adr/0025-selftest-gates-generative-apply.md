---
status: accepted
---

# `selftest` gates every generative `apply` and is a flake check

`selftest` exercises the pinned tool surface against throwaway synthetic material, never real credentials, and any generative `apply` requires a passing run rather than trusting the operator to remember. Checks report pass, fail, or unreachable in `verify`'s existing vocabulary, and the same set runs everywhere, so the environment decides what is reachable. It is exposed as a Nix flake check, which makes `nix flake check` the integration point for CI and for reviewing a pin bump.
