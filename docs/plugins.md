# Plugins

Cryptid ships these plugins:

| Plugin | Manages |
| --- | --- |
| `pgp` | PGP primary keys, subkeys, certificates, and token landings |
| `age` | age identities, recipient groups, sealed artifacts, and PIV landings |
| `ssh` | SSH keys, authorized-key groups, and FIDO2 landings |
| `yubikey` | YubiKey applet provisioning and device presence |
| `qrencode` | QR-code outputs |

Credential plugins declare their own algorithms, purposes, recipes, and validation. The YubiKey plugin owns device-wide facts and applet provisioning. A credential landing uses both: the credential plugin controls the credential, while the device plugin controls the applet's provisioning.

Third-party plugins are Nix packages that install an executable named `cryptid-plugin-<name>` and `share/cryptid/<name>/plugin.nix`. The package supplies the schema module and the executable together. Cryptid discovers the executable on `PATH` and uses the plugin contract described in [ADR-0047](adr/0047-the-plugin-contract-is-small-and-versioned-by-an-integer.md).
