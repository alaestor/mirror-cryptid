# Active ADRs

These decisions still constrain the project. Earlier ADRs are historical reference in [docs/.old/adr](../.old/adr).

| ADR | Decision |
| --- | --- |
| [0001](0001-runtime-schema.md) | The app home holds the runtime Nix schema |
| [0002](0002-plugin-boundary.md) | Plugins package their schema and executable together |
| [0003](0003-vault-backends.md) | Vault backends share a core interface |
| [0004](0004-recovery-instructions.md) | Recovery instructions do not require Cryptid |
| [0005](0005-atomic-generations.md) | Filesystem generations commit atomically |
| [0006](0006-applet-provisioning.md) | Provisioning is explicit, applet-scoped, and destructive |
| [0007](0007-landings.md) | A landing is a credential-device artifact |
| [0008](0008-path-query.md) | Cryptid returns artifact paths instead of exporting |
| [0009](0009-plugin-reported-destructiveness.md) | Plugins report destructive actions |
| [0010](0010-pgp-material-off-piv.md) | PGP material does not land on the PIV applet |
