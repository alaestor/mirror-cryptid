{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  credentials.primary = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "ed25519";
    config.expiry = "invalid-pgp-expiry";
    config.userids = [ "Operator <operator@example.test>" ];
  };
}
