# Active ADRs

These decisions still constrain the project. Each records what was decided and why, not how the code currently spells it.

Every ADR carries YAML frontmatter with a `status` of `proposed`, `accepted`, `deprecated`, or `superseded by ADR-NNNN`. An ADR is conceptually immutable once accepted and pushed: correct a defect or sharpen a term, but record a change of mind by superseding it. When you supersede one, set the old ADR's `status` and say in the new ADR what survived and what moved, so the pair reads as a history rather than a contradiction.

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
| [0011](0011-rules-forbid-policy-branching.md) | Rules forbid policy branching |
| [0012](0012-credential-options-nest-under-config.md) | A credential is exactly one plugin's, and its options nest under `config` |
| [0013](0013-judgment-follows-scope.md) | Judgment follows scope |
| [0014](0014-plugin-contract-is-minimal-and-versioned.md) | The plugin contract is what a third party cannot be conformant without |
| [0015](0015-requires-is-a-ceiling-then-binding.md) | `requires` is a ceiling in `describe` and binding in `plan` |
| [0016](0016-recipes-are-published-and-own-their-proof.md) | A plugin publishes named recipes, and a recipe owns its proof |
| [0017](0017-mechanisms-are-published-and-name-their-arguments.md) | A mechanism is published in a menu and names its own arguments |
| [0018](0018-no-shared-plugin-library.md) | No shared plugin library |
| [0019](0019-vault-backends-run-inside-core.md) | A vault backend runs inside core, where a plugin runs as a subprocess |
| [0020](0020-proof-is-mandatory-and-per-target.md) | `proof` is a mandatory verb, answered per target and tri-state |
| [0021](0021-plugins-proof-gate-their-own-apply.md) | A plugin proof-gates its own irreversible apply |
| [0022](0022-apply-re-derives-the-downstream-closure.md) | `apply` re-derives the downstream closure |
| [0023](0023-group-recipe-gates-apply-on-a-proof.md) | A group's encryption recipe gates its apply on a proof |
| [0024](0024-diagnostics-are-named-and-levelled.md) | Diagnostics are named, and levelled individually by the operator |
| [0025](0025-selftest-gates-generative-apply.md) | `selftest` gates every generative `apply` and is a flake check |
| [0026](0026-device-secrets-are-per-applet-artifacts.md) | Device secrets are per-applet vault artifacts owned by the device plugin |
| [0027](0027-secrets-file-is-operator-facing-only.md) | The device secrets file is operator-facing, and cryptid never reads it back |
| [0028](0028-secret-producers-are-declared-and-validated.md) | A device secret's producer is declared, and its output is validated |
| [0029](0029-landing-origin-is-a-recipe.md) | A landing's origin is a recipe, and its discoverability is a parameter |
| [0030](0030-touch-policy-belongs-to-the-landing.md) | Touch policy belongs to the landing, not to the applet |
| [0031](0031-certifiedby-is-a-co-residency-claim.md) | `certifiedBy` is a co-residency claim for a sign-capable subkey |
| [0032](0032-on-card-keyset-is-one-certificate.md) | An on-card PGP keyset is one certificate minted by the primary's landing |
| [0033](0033-landings-are-addressed-per-side.md) | A landing is addressed per side, not per pairing |
| [0034](0034-no-shipped-branch-takes-a-double.md) | No shipped branch may take a hardware double |
| [0035](0035-double-is-isolated-by-namespace.md) | A hardware double is isolated by namespace, not by addressing |
| [0036](0036-double-may-use-a-real-crypto-library.md) | The hardware double may depend on a real crypto library |
| [0037](0037-pgp-accepts-hardware-exposure-for-a-primary.md) | `pgp` accepts `hardware` exposure for a primary |
| [0038](0038-host-material-sealing-is-an-age-mechanism.md) | Host material sealing is a mechanism the `age` plugin publishes |
| [0039](0039-irreversible-hardware-policy-requires-local-opt-in.md) | Irreversible hardware policy requires local opt-in |
| [0040](0040-credential-artifacts-are-addressed-per-side.md) | Credential artifacts are addressed per side |
| [0041](0041-max-exposure-is-policy-not-origin.md) | Maximum exposure is policy, not origin |
