# Mandatory with no default per ADR-0005, same as `rotationCadence` -- but plugin-owned,
# so it's the pgp plugin's own option that goes undefined here rather than a shared-base
# field.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    rotationCadence = "13mo";
    config.expiry = "13mo";
  };
}
