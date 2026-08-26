# `vault.provider`'s enum is the composed backend set.
{
  schemaVersion = 1;
  vault.provider = "veracrypt";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
}
