{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  credentials.backup = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "invalid-duration";
    config.algorithm = "x25519";
  };
}
