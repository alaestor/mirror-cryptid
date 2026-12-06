# `vault.provider`'s enum is the composed backend set.
{
  schemaVersion = 1;
  vault.provider = "veracrypt";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
}
