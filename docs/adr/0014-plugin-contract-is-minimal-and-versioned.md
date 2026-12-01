---
status: superseded by ADR-0042
---

# The plugin contract is what a third party cannot be conformant without

A behaviour is contract if and only if a third-party plugin is unusable without it, so `probe`'s facts, the JSON-on-stdio framing, and the verb set are contract, while anything cryptid's own plugins merely happen to share, such as `export`'s key names, is convention and free to differ. `describe` carries the contract version as one monotonic integer, and core refuses an integer it does not recognise, loudly and without negotiation, because there is one implementation of core and a version range would be machinery for an ecosystem that does not exist.
