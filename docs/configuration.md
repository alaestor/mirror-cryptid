# Configuration

The app home defaults to `$CRYPTID_HOME`, then `$XDG_STATE_HOME/cryptid`, then `~/.local/state/cryptid`. Use `--home` when operating a different home. It holds the vault, generated artifacts, and recovery instructions.

Cryptid reads `schema/default.nix` in the app home unless you set
`CRYPTID_SCHEMA` or pass `--schema FILE`. The flag takes precedence over the
environment variable. A flake can generate the schema separately and point
Cryptid at it without moving or replacing the app home:

```sh
cryptid --home /var/lib/cryptid --schema /etc/cryptid/system.nix plan alice/primary
```

The schema must be self-contained. Relative imports can read files in its
directory, including when that directory is deployed as a symlink to a Nix store
bundle. Runtime evaluation does not fetch inputs, build derivations, or contact
the Nix daemon. If the configuration depends on flake inputs or NixOS settings,
assemble those values into the schema at build time. Do not put decrypted
secrets in the schema or the Nix store.

This declaration creates an offline PGP certification key:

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

Run `cryptid explain alice/primary` to inspect the rule before applying it. The schema rejects unknown options and invalid combinations. Plugin-specific options always go in `config`.

The credential is the recipe to apply. Its vault key and public certificate have separate artifact names, `alice/primary.private` and `alice/primary.public`. Use the side-qualified name in a group or output input, and with `cryptid path` when you need one file. Applying the credential also updates derived groups that consume its public artifact. It does not run an output that generates new material; name that output explicitly.

Use `landings.<credential>.<device>` to place a credential on hardware. A landing's recipe and options are plugin-specific (for example, `age` PIV landings require `config.type` — `"tag"` or `"tagpq"` — alongside `slot`, `pinPolicy`, and `touchPolicy`, and `ssh` hardware landings restrict algorithms to what FIDO2 or PIV supports). Declare `devices.<name>` separately when Cryptid must provision a token applet. See [plugins](plugins.md) for the supported algorithms and landing combinations.

Applet provisioning supports PIN, PUK, and management-key producers and initial
retry limits. For OpenPGP, declare `retries = { user = 10; reset = 10; admin = 10; };`
alongside user and admin PIN producers. Each limit must be 1 through 99. For PIV,
declare `retries = { pin = 10; puk = 10; };` alongside PIN, PUK, and management-key
producers. Each limit must be 1 through 255. Supply every limit for the applet;
omitting `retries` leaves factory limits in effect after initial reset.

Cryptid sets limits after the initial destructive reset and before replacing
secrets. This ordering matters: PIV's retry command restores its factory PIN and
PUK; older OpenPGP tokens can also restore factory PINs. A failed or uncertain step
blocks further provisioning and preserves the recovery journal. A reset-code limit
does not install an OpenPGP reset code.

Ordinary PIN rotations preserve the recorded retry policy without running the
retry command again. Changing the policy, or adding one to an existing generation
without a recorded policy, refuses before hardware access. Such changes require a
separately reviewed reprovisioning procedure, not a blind retry or deletion of state.
Hardware support still depends on the token and firmware; a native-tool refusal
does not authorize a fallback. Nonempty transport policies and other applet-wide
policy fields remain refused. Landing-specific touch policies remain plugin-owned.

Group outputs must be single filenames, not absolute paths or nested paths.
Bookkeeping names such as `metadata` and `inputs.json` are reserved. Provisioned
device names must also produce a single `<device>.env` filename. Command producers
require nonempty argv with a nonempty executable name.

`path` addresses the primary payload declared by the owning plugin, including
artifacts that also carry provenance or landing records. It never discards JSON
files by extension. An undeclared legacy payload remains addressable only when its
generation contains exactly one file besides metadata.
