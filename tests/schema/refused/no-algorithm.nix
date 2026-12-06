# Mandatory with no default, same as `rotationCadence` -- but plugin-owned,
# so it's the pgp plugin's own option that goes undefined here rather than a shared-base
# field.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config = {
      expiry = "13mo";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
}
