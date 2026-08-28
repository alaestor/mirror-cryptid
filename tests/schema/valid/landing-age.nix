# A real plugin's landing `config`, not the synthetic `signing-only` fixture's: `age`
# publishes only `generate-on-card` (PIV cannot import) and a `landing` module with `slot`
# (one of PIV's twenty retired slots, 82-95), `pinPolicy`, and `touchPolicy`, in
# `age-plugin-yubikey`'s own vocabulary.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/card-encrypt" = {
    type = "age";
    purpose = "encryption";
    exposure = "hardware";
    rotationCadence = "13mo";
    config.algorithm = "x25519";
  };
  landings."alice/card-encrypt"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.slot = "82";
    config.pinPolicy = "once";
    config.touchPolicy = "cached";
  };
}
