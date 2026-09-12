---
status: accepted
---

# The app home holds the runtime Nix schema

Cryptid reads `schema/default.nix` from the app home on every invocation. Nix modules provide the shared schema and plugin extensions, while the build fixes only the available plugins and vault providers. A cached manifest or build-time schema would let the declaration and the state Cryptid uses diverge.
