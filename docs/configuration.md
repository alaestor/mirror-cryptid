# Configuration

The app home defaults to `$CRYPTID_HOME`, then `$XDG_STATE_HOME/cryptid`, then `~/.local/state/cryptid`. Pass `--home` to target a different home. It holds the vault, generated artifacts, and `RECOVERY.md`.

Cryptid evaluates `schema/default.nix` inside the app home unless `CRYPTID_SCHEMA` or `--schema FILE` is set (`--schema` takes precedence):

```sh
cryptid --home /var/lib/cryptid --schema /etc/cryptid/system.nix plan alice/primary
```

Schemas must be self-contained. Relative imports may read files inside the schema directory (including when symlinked to a Nix store bundle). Runtime evaluation is restricted: it never fetches inputs, builds derivations, or contacts the Nix daemon. Assemble flake or NixOS values at build time, and never put decrypted secrets in a schema or the Nix store.

## Top-level blocks

| Block | Purpose |
| --- | --- |
| `schemaVersion` | Must be `1`. |
| `vault` | `{ provider = "luks" \| "age-tarball"; retain = 5; }` (`retain` controls kept vault generations). |
| `identities` | Optional named identity metadata; credentials reference them via `identity = "<name>"` so CLI selectors can target a whole identity. |
| `devices` | Hardware tokens keyed by logical name (`serial`, `meta`, and optional `provision.openpgp` / `provision.piv`). |
| `credentials` | Declared keys; plugin-specific options always nest under `config`. |
| `landings` | `landings.<credential>.<device>` places a credential on hardware with a plugin-specific `recipe` and `config`. |
| `groups` | Derived collections of member artifacts (for example `mutually-encryptable` age recipient lists or `grant-usable` SSH `authorized_keys`). |
| `outputs` | Explicit derived outputs using a plugin mechanism (for example `age-encrypt`, OpenPGP certification, or revocation). |
| `settings` | `warnings-as-errors = false;` and `diagnostics.<name> = "problem" \| "warning" \| "info" \| "ignore";` to override individual diagnostic levels. |

## Example

This declaration creates an offline PGP certification primary:

```nix
{
  schemaVersion = 1;
  vault.provider = "luks";

  identities.alice.meta.description = "Personal identity.";

  credentials."alice/primary" = {
    type = "pgp";
    identity = "alice";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    meta.description = "Offline certification primary.";
    config = {
      algorithm = "ed25519";
      expiry = "13mo";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
}
```

Run `cryptid explain alice/primary` to inspect the rule before applying. The schema rejects unknown options and invalid combinations.

A credential's private and public halves have separate artifact names: `alice/primary.private` and `alice/primary.public`. Use side-qualified names in group members, output inputs, and `cryptid path`. Applying a credential cascades to derived groups and `age-encrypt` outputs; OpenPGP certification/revocation outputs still require explicit naming.

See [plugins](plugins.md) for supported algorithms, landing recipes, and group/output rules.

## Applet provisioning and retry limits

Declare `devices.<name>.provision.<applet>` only when Cryptid should manage that applet's PINs/PUKs/management key. Every known role for a declared applet must specify a producer (`{ prompt = true; }` or `{ command = [ "exe" "arg" ... ]; }`):

- **OpenPGP** (`provision.openpgp`): `pins.{user,admin}`; optional `retries = { user = 10; reset = 10; admin = 10; };` (each `1..99`). Setting a reset-code retry limit does not install an OpenPGP reset code.
- **PIV** (`provision.piv`): `pins.{pin,puk,management-key}`; optional `retries = { pin = 10; puk = 10; };` (each `1..255`).

Omitting `retries` leaves factory limits after initial reset. Cryptid sets retry limits immediately after the initial destructive reset and before setting replacement secrets (since changing PIV retries resets factory PIN/PUK). Ordinary PIN rotations preserve the recorded retry policy without rerunning the retry command; changing `retries` on an existing generation refuses before hardware access and requires a reviewed reprovisioning procedure. Nonempty `transports` policies are refused; landing touch policies remain plugin-owned.

## Naming rules

Group outputs must be single filenames (no slashes, never `metadata` or `inputs.json`). Provisioned device names must yield a valid single `<device>.env` filename. Command producers require a nonempty argv with a nonempty executable name.
