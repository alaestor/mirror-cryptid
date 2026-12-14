---
status: accepted
---

# Judgment follows scope

Core judges what core declares, and a plugin judges what it declares. `algorithm` and `expiry` live in each plugin's `config` rather than in the shared credential base, because only the owning plugin can interpret them and equality between two curve names is a coincidence of spelling rather than evidence of compatibility. Algorithm and expiry diagnostics (such as `pgp-algorithm-agrees` and `pgp-expiry-imminent`) are plugin findings, and core's shared facts vocabulary is `exists` alone.
