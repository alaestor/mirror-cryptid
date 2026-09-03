# A real plugin's landing `config`, not the synthetic `signing-only` fixture's: `pgp`
# publishes `generate-on-card`/`copy-to-card` and a `landing` module with only
# `touchPolicy`, in `oct`'s own vocabulary (ADR-0066). No `slot` here -- SIG/DEC/AUT follow
# one-to-one from `purpose`, and per ADR-0076 the SIG slot itself is the keyset's
# certification primary, not a `signing`-purpose subkey (there is no card slot for one).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "hardware";
    rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  landings."alice/primary"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
