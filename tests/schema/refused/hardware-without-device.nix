# Hardware exposure has to say which token.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/card-sign" = {
    type = "pgp";
    purpose = "signing";
    exposure = "hardware";
    algorithm = "ed25519";
    rotationCadence = "13mo";
  };
}
