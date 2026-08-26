# A device reference resolves to a declared device or it is a typo.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/card-sign" = {
    type = "pgp";
    purpose = "signing";
    exposure = "hardware";
    device = "yubikey-spare";
    rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
}
