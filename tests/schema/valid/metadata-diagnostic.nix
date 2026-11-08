{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  credentials.a = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "never";
    config.algorithm = "x25519";
  };
  settings.diagnostics.metadata-unreadable = "warn";
}
