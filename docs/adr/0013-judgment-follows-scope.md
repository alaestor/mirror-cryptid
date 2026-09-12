---
status: accepted
---

# Judgment follows scope

Core judges what core declares, and a plugin judges what it declares. `algorithm` and `expiry` live in each plugin's `config` rather than in the shared credential base, because only the owning plugin can interpret them and equality between two curve names is a coincidence of spelling rather than evidence of compatibility. `verify`'s `algorithm_agrees` and `expiry_is_not_imminent` are plugin findings, and core's shared facts vocabulary is `exists` alone.
