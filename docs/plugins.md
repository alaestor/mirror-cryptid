# Plugins

Cryptid ships these plugins:

| Plugin | Manages |
| --- | --- |
| `pgp` | PGP primary keys, subkeys, certificates, and token landings |
| `age` | age identities, recipient groups, sealed artifacts, and PIV landings |
| `ssh` | SSH keys, authorized-key groups, and FIDO2 and PIV landings |
| `yubikey` | YubiKey applet provisioning and device presence |

Credential plugins declare their own algorithms, purposes, recipes, and validation. The YubiKey plugin owns device-wide facts and applet provisioning. A credential landing uses both: the credential plugin controls the credential, while the device plugin controls the applet's provisioning.

Third-party plugins are Nix packages that install an executable named `cryptid-plugin-<name>` and `share/cryptid/<name>/plugin.nix`. The package supplies the schema module and the executable together. Cryptid discovers the executable on `PATH` and uses the plugin contract described in [ADR-0002](adr/0002-plugin-boundary.md).

Contract version 2 requires `proof-plan` as well as `proof`. `proof-plan` declares only the requirements of checking a target. It cannot request actions or a replacement PIN. If the current PIN is not stored, bare `proof` asks the operator for it rather than running its configured producer; without a terminal, it refuses.

Plugins may advertise the optional `recipe` verb in `describe.verbs`. It returns
`steps` in the same format as `recover`, describing how to produce the target with
native tools even when its plan is a no-op. It must not probe hardware, authenticate,
run secret producers, or mutate state. Shipped plugins support it; older plugins
fall back to an explanation explicitly labeled as the current plan only.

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

Credential schema plugins declare physical slot ownership with `landingResources`.
This function receives `{ landing, credential }`, both evaluated declarations,
and returns a list of `{ applet, slot }` records. Core pairs each record with the
normalized device serial and refuses duplicate claims, even
across plugins or logical device aliases. Different slots on one token may coexist.

Schema plugins publish configurable finding names in `diagnostics`. Only implemented
output mechanisms belong in `mechanisms`; QR and paperkey outputs are not supported.

An SSH `copy-to-piv` landing records a generation only after the declared token signs a challenge that verifies against the vault-minted key. `verify` remains touchless and cannot confirm that the key is still on the token; run `proof` for that check.
