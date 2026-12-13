# Plugins

Cryptid ships these plugins:

| Plugin | Manages |
| --- | --- |
| `pgp` | PGP primary keys, subkeys, certificates, and token landings |
| `age` | age identities, recipient groups, sealed artifacts, and PIV landings |
| `ssh` | SSH keys, authorized-key groups, and FIDO2 and PIV landings |
| `yubikey` | YubiKey applet provisioning and device presence |

Credential plugins declare their own algorithms, purposes, recipes, and validation. The YubiKey plugin owns device-wide facts and applet provisioning. A credential landing uses both: the credential plugin controls the credential, while the device plugin controls the applet's provisioning.

Cryptid 0.1 supports only the plugins it ships. Their schema modules and executables
ship together in one package. The subprocess interface is internal, not an
extension API. See [ADR-0042](adr/0042-plugins-are-internal.md).

Contract version 2 requires `proof-plan` as well as `proof`. `proof-plan` declares only the requirements of checking a target. It cannot request actions or a replacement PIN. If the current PIN is not stored, bare `proof` asks the operator for it rather than running its configured producer; without a terminal, it refuses.

The built-in plugins advertise the `recipe` verb in `describe.verbs`. It returns
`steps` in the same format as `recover`, describing how to produce the target with
native tools even when its plan is a no-op. It must not probe hardware, authenticate,
run secret producers, or mutate state.

An `apply` or `proof` request may include `progress`, an inherited writable file
descriptor. Plugins may write public target and interaction-phase notices there.
Keep stdout reserved for the JSON response. Do not forward arbitrary native output
or secret values to this channel. If the descriptor is absent or closed, continue
without notices; display failure must not turn completed hardware mutation into a
new operation failure.

Device plugins publish `pinConstraints` in `describe`, keyed by applet and role.
Each entry has a full-match regular expression `pattern`, an encoded UTF-8
`maxBytes` limit, and a human-readable `description`. Core validates stored,
produced, and typed values against these constraints before invoking any apply
verb. Plugins must enforce the same constraints at their mutation boundary.
New typed values require confirmation. Validation checks format, not whether a PIN
authenticates to a token; it spends no hardware retries and does not make a
multi-target apply atomic.

Credential schema plugins declare physical resource ownership with `landingResources`.
This function receives `{ landing, credential }`, both evaluated declarations,
and returns resource records such as `{ applet, slot }` (OpenPGP, PIV) or
`{ applet, application }` (FIDO2). Core pairs each record with the normalized
device serial and refuses duplicate claims, even across plugins or logical device
aliases. Different slots or applications on one token may coexist.

Schema plugins publish configurable finding names in `diagnostics`. Only implemented
output mechanisms belong in `mechanisms`; QR and paperkey outputs are not supported.

## Supported algorithms and landings

### `age`

Software `age` credentials support `x25519` (`age1…`) and `mlkem768x25519` (`age1pq1…`).

PIV `generate-on-card` landings require `config.type` (`"tag"` or `"tagpq"`), `slot`
(`"82"`–`"95"`), `pinPolicy` (`"always"`, `"once"`, or `"never"`), and `touchPolicy`
(`"always"`, `"cached"`, or `"never"`):

- **`tag`** generates a classic P-256 key and self-signed PIV certificate (1 signing touch
  plus 1 proof touch under `touchPolicy = "always"`), emitting a v1 stub and an
  `age1tag1…` recipient.
- **`tagpq`** generates a hybrid ML-KEM-768 + P-256 identity, storing an RFC 9925 unsigned
  certificate (0 certificate-signing touches, 1 proof touch) and a C2SP `piv-data` object
  at `0x5FA100 | slot`, emitting a v2 stub and an `age1tagpq1…` recipient. When `pinPolicy`
  is `"once"` or `"always"`, Cryptid seals the ML-KEM-768 seed with AES-256-GCM under the
  token's PIN-gated PIV Iris key (`0x5FC121`, shared across `tagpq` slots on the token).
  When `pinPolicy = "never"`, the ML-KEM-768 seed is stored unencrypted (`kind = 0`) in
  publicly readable PIV data, leaving only the P-256 component hardware-bound.

`mutually-encryptable` groups enforce stanza-family compatibility: classic `x25519`
credentials pair only with `tag` landings, and post-quantum `mlkem768x25519` credentials
pair only with `tagpq` landings.

Upgrading from `age-plugin-yubikey` 0.5.x to 0.6.0 changes classic P-256 readback from v0
stubs and `age1yubikey1…` recipients to v1 stubs and `age1tag1…`. Existing 0.5.x landing
records will report mismatch drift until reconciled.

### `ssh`

Software `ssh` credentials support `ed25519`, `ecdsa-p256`, and `mldsa44-ed25519`
(`ssh-mldsa44-ed25519`). `grant-usable` groups may mix classic and post-quantum keys.
Upstream OpenBSD/OpenSSH development trees have also added `ssh-mldsa87-p384`
(`ssh-mldsa87-p384-cert`, ML-DSA-87 + ECDSA NIST P-384 from
`draft-ietf-sshm-composite-sigs-01`), which is not yet present in pinned OpenSSH 10.6p2;
check future OpenSSH releases in nixpkgs and adopt it when available.

Hardware landings do not support `mldsa44-ed25519`:

- **FIDO2** (`generate-on-card`) supports `ed25519` and `ecdsa-p256`.
- **PIV** (`copy-to-piv`) supports only `ecdsa-p256`. An SSH `copy-to-piv` landing records
  a generation only after the declared token signs a challenge that verifies against the
  vault-minted key. `verify` remains touchless and cannot confirm that the key is still on
  the token; run `proof` for that check.
