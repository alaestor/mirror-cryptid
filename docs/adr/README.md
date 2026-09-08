# Active ADRs

These ADRs record choices that still constrain the project. All other ADRs are historical reference in [docs/.old/adr](../.old/adr).

| ADR | Decision |
| --- | --- |
| [0001](0001-no-lock-in-scoped-to-cryptids-own-state.md) | Avoid lock-in for Cryptid-owned state |
| [0002](0002-legibility-over-cleverness.md) | Prefer legibility over cleverness |
| [0011](0011-irreversible-operations-commit-atomically.md) | Commit irreversible operations atomically |
| [0012](0012-schema-is-a-nix-module-system-with-a-shared-base.md) | Use a Nix module schema with a shared base |
| [0013](0013-app-home-schema-is-cryptids-sole-operating-source-of-truth.md) | Read the schema from the app home |
| [0014](0014-vault-backend-is-a-pluggable-interface.md) | Use pluggable vault backends |
| [0017](0017-recovery-invariant-binds-instructions-not-toolchain-availability.md) | Keep recovery independent of Cryptid's toolchain |
| [0021](0021-plugin-wire-format-is-json-on-stdio.md) | Use JSON over standard input and output for plugins |
| [0029](0029-the-schema-is-evaluated-at-runtime-not-frozen-into-the-build.md) | Evaluate schemas at runtime |
| [0041](0041-a-plugin-is-a-package-carrying-both-halves.md) | Package plugin schemas with their executables |
| [0047](0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md) | Keep the plugin contract small and versioned |
| [0054](0054-applet-provisioning-is-declared-by-presence.md) | Provision applets only when declared |
| [0055](0055-cryptid-touches-only-the-applets-it-was-told-to-touch.md) | Touch only declared applets |
| [0056](0056-provisioning-is-a-wipe-and-rotation-is-the-only-in-place-operation.md) | Treat provisioning as a reset |
| [0062](0062-a-plugin-reports-destructiveness-rather-than-core-inferring-it.md) | Let plugins report destructive work |
| [0064](0064-a-landing-is-a-first-class-artifact.md) | Treat a credential landing as an artifact |
| [0079](0079-cryptid-answers-a-path-query-and-does-not-export.md) | Return artifact paths instead of exporting |
