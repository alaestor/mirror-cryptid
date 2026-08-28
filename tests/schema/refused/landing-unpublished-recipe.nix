# A landing's `recipe` must be published by its credential's plugin, the same class of
# refusal a group's unpublished recipe already is (ADR-0065).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/card-sign" = {
    type = "signing-only";
    purpose = "signing";
    exposure = "hardware";
    rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "teleport-onto-card";
  };
}
