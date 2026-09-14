# A landing's `recipe` must be published by its credential's plugin, the same class of
# refusal a group's unpublished recipe already is.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/card-sign" = {
    type = "signing-only";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "teleport-onto-card";
  };
}
