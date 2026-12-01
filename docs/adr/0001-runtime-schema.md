---
status: accepted
---

# The app home holds the runtime Nix schema

Cryptid reads its Nix declaration at runtime, defaulting to `schema/default.nix`
in the app home. Operators can select a different file without moving any state.
The build fixes the available plugins and vault providers, not the declaration.
The declaration can be assembled at build time, but Cryptid evaluates it at
runtime rather than reusing a cached manifest.

Runtime evaluation may read the selected schema and its local fragments, plus
Cryptid's bundled evaluator. It does not consult external Nix search paths,
fetch inputs, build derivations, or require a Nix daemon.
