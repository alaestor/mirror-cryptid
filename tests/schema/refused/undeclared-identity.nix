# An identity reference resolves to a declared identity or it is a typo.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/sign" = {
    type = "pgp";
    identity = "alice";
    purpose = "signing";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
}
