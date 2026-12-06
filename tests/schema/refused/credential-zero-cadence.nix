{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/key" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "0d";
    config.algorithm = "x25519";
  };
}
