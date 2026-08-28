# A real plugin's landing `config`, not the synthetic `signing-only` fixture's: `pgp`
# publishes `generate-on-card`/`copy-to-card` and a `landing` module with only
# `touchPolicy`, in `oct`'s own vocabulary (ADR-0066). No `slot` here -- SIG/DEC/AUT follow
# one-to-one from `purpose`.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/card-sign" = {
    type = "pgp";
    purpose = "signing";
    exposure = "hardware";
    rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
