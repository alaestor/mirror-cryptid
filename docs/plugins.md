# Plugins

Cryptid ships four internal plugins in the same package as the CLI:

| Plugin | Manages |
| --- | --- |
| `pgp` | OpenPGP primaries, subkeys, certificates, groups, outputs, and OpenPGP-applet landings |
| `age` | age identities, recipient groups, `age-encrypt` outputs, and PIV landings |
| `ssh` | SSH keys, authorized-key groups, and FIDO2 / PIV landings |
| `yubikey` | YubiKey applet provisioning, device secrets, and presence checks |

Credential plugins own their algorithms, purposes, recipes, and validation; `yubikey` owns device-wide facts and applet provisioning. Plugins are internal to the Cryptid package — there is no third-party plugin API (see [ADR-0042](adr/0042-plugins-are-internal.md)).

## Supported algorithms and landings

### `pgp`

Software and hardware `pgp` credentials support `ed25519` and `rsa4096` across `certification`, `signing`, `encryption`, and `authentication` purposes:

- **Certification primaries** (`purpose = "certification"`) require nonempty `config.userids` and accept `config.canSign` (default `false`).
- **Subkeys** (`signing`, `encryption`, `authentication`) require `config.certifiedBy` naming the primary's `.private` artifact (or `.public` for an on-card keyset), forbid `userids` and `canSign`, and inherit their primary's identities.
- **OpenPGP landings** target the card's SIG/DEC/AUT slots automatically by purpose with `config.touchPolicy` (`Off`, `On`, `Cached`, or `Fixed`/`CachedFixed` with `config.allowIrreversible = true`):
  - `generate-on-card` mints the whole on-card keyset from the certification primary (`canSign = true` required; subkeys observe their slots and cannot `generate-on-card` on `signing`).
  - `copy-to-card` imports a vault-minted credential into its slot.
- **Outputs**: `pgp-certify` and `pgp-revoke` (must be named explicitly on `apply`).

### `age`

Software `age` credentials support `x25519` (`age1…`) and `mlkem768x25519` (`age1pq1…`).

PIV `generate-on-card` landings require `config.type` (`"tag"` for `x25519` or `"tagpq"` for `mlkem768x25519`), `slot` (`"82"`–`"95"`), `pinPolicy` (`"always"`, `"once"`, or `"never"`), and `touchPolicy` (`"always"`, `"cached"`, or `"never"`):

- **`tag`** generates a classic P-256 key and self-signed PIV certificate (1 signing touch plus 1 proof touch under `touchPolicy = "always"`), emitting a v1 stub and an `age1tag1…` recipient.
- **`tagpq`** generates a hybrid ML-KEM-768 + P-256 identity with an RFC 9925 unsigned certificate (0 cert-signing touches, 1 proof touch) and a C2SP `piv-data` object at `0x5FA100 | slot`, emitting a v2 stub and an `age1tagpq1…` recipient. Under `pinPolicy = "once"` or `"always"`, Cryptid seals the ML-KEM-768 seed with AES-256-GCM under the token's PIN-gated PIV Iris key (`0x5FC121`, shared across `tagpq` slots). Under `pinPolicy = "never"`, the ML-KEM-768 seed is stored unencrypted (`kind = 0`) in publicly readable PIV data, leaving only the P-256 component hardware-bound.
- **Management keys**: `age-plugin-yubikey --generate --type tagpq` accepts only a factory-default or PIN-protected management key and refuses Cryptid-provisioned custom unprotected management keys. Never run `ykman piv access change-management-key --protect` on a Cryptid-managed token (it invalidates the vault's stored management key); use `cryptid apply` instead.
- **Groups & outputs**: `mutually-encryptable` groups enforce a single stanza family (`x25519` pairs only with `tag`; `mlkem768x25519` pairs only with `tagpq`). The `age-encrypt` output mechanism seals a declared input artifact to an age recipient or group and cascades automatically on `apply`.
- **0.5.x → 0.6.0 drift**: `age-plugin-yubikey` 0.6.0 emits v1 stubs and `age1tag1…` recipients instead of 0.5.x's v0/`age1yubikey1…`; older records report drift until reconciled.

### `ssh`

Software `ssh` credentials support `ed25519`, `ecdsa-p256`, and `mldsa44-ed25519` (`ssh-mldsa44-ed25519`). `grant-usable` groups may mix classic and post-quantum keys.

Hardware landings do not support `mldsa44-ed25519`:

- **FIDO2 (`generate-on-card`)**: `authentication` purpose only; supports `ed25519` and `ecdsa-p256` with `discoverable`, `application` (`ssh:…`), `verifyRequired`, and `touchRequired`. When `verifyRequired = true`, set a FIDO PIN on the token first and configure `SSH_ASKPASS` (for example `cryptid-fido-askpass` from `.#cryptid-with-tools` or `helpers/fido-askpass.sh`) with `SSH_ASKPASS_REQUIRE=force` and a non-empty `DISPLAY` placeholder on headless terminals.
- **PIV (`copy-to-piv`)**: `signing` purpose only; supports `ecdsa-p256` with `slot`, `pinPolicy`, and `touchPolicy`. Imports the vault-minted key, writes a self-signed X.509 certificate into the slot, and records a generation only after a signing challenge verifies against the vault key. `verify` is touchless and cannot confirm the slot still signs; run `proof`.

## Internal plugin contract

Built-in plugins implement contract version 2 over JSON stdio with secrets passed via inherited file descriptors:

- **`proof-plan` / `proof`**: `proof-plan` declares check requirements without actions or replacement PINs. If a current PIN is absent from the vault, bare `proof` prompts at the terminal rather than running a producer (refusing without a TTY).
- **`recipe`**: returns native-tool `steps` for `explain` without probing hardware, authenticating, running producers, or mutating state.
- **Touch requirements**: each `{"touch": {"device": "...", "operation": "pgp.sign", "phase": "...", "source": "...", "policy": "...", "member": null}}` describes one possible wait. `operation` is a stable, plugin-namespaced operation kind (lowercase ASCII letters and digits separated into words by dots or hyphens, starting with a letter). `phase` is display text and may vary with policy or slot. Older reports without an ID remain unattributed; never infer one from prose. Group proofs can identify a member. Core counts each entry once, even on the same token, and accepts legacy numeric estimates. These are operation allowances, not a physical count or execution order: caching may suppress a prompt and a native operation may ask more than once.
  Bundled IDs: `pgp.readback`, `pgp.certify`, `pgp.sign`, `pgp.decrypt`, `age.piv.self-sign`, `age.piv.decrypt`, `ssh.piv.sign`, `ssh.fido.enroll`, `ssh.fido.sign`. A group uses the same ID as the corresponding individual operation; use the target and member to distinguish them.
- **`progress` fd**: optional writable descriptor on `apply`/`proof` for public target and touch-phase notices; stdout remains strictly JSON and write errors never fail a completed hardware mutation.
- **`pinConstraints`**: published by device plugins in `describe` (regex `pattern`, UTF-8 `maxBytes`, `description`); core validates stored, produced, and typed values before `apply`, and plugins re-enforce them at the mutation boundary.
- **`landingResources`**: schema-level hook returning `{ applet, slot }` or `{ applet, application }` records paired with normalized device serials to forbid cross-plugin slot/application collisions.
- **`diagnostics` / `mechanisms`**: plugins publish their configurable diagnostic names and implemented output mechanisms (QR and paperkey outputs are not supported).
