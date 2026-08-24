# `vault.provider`'s enum is the composed backend set.
{
  schemaVersion = 1;
  vault.provider = "veracrypt";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    algorithm = "ed25519";
    rotationCadence = "extend/13mo";
  };
}
