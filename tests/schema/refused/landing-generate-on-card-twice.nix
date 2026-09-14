# At most one landing of a credential may select `generate-on-card`: generating on-card
# twice mints two different keys wearing one name.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  devices.yubikey-backup.meta.description = "Backup token.";
  credentials."alice/card-sign" = {
    type = "signing-only";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "generate-on-card";
  };
  landings."alice/card-sign"."yubikey-backup" = {
    recipe = "generate-on-card";
  };
}
