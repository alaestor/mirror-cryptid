# Configuration

The app home defaults to `$CRYPTID_HOME`, then `$XDG_STATE_HOME/cryptid`, then `~/.local/state/cryptid`. Use `--home` when operating a different home. Put the declaration in `schema/default.nix` below that directory.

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

Use `landings.<credential>.<device>` to place a credential on hardware. A landing's recipe and options are plugin-specific. Declare `devices.<name>` separately when Cryptid must provision a token applet. See [plugins](plugins.md) for the supported combinations.
