# A card-generated key has no vault private artifact to copy to another token.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.first.meta.description = "First token.";
  devices.second.meta.description = "Second token.";
  credentials."alice/key" = {
    type = "signing-only";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/key".first.recipe = "generate-on-card";
  landings."alice/key".second.recipe = "copy-to-card";
}
