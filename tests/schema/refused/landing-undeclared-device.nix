# A landing's device key resolves to a declared device or it is a typo (ADR-0064).
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/card-sign" = {
    type = "signing-only";
    purpose = "signing";
    exposure = "hardware";
    rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-sign"."yubikey-spare" = {
    recipe = "generate-on-card";
  };
}
