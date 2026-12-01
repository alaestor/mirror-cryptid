{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  credentials.primary = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "invalid-pgp-algorithm";
    config.userids = [ "Operator <operator@example.test>" ];
  };
}
