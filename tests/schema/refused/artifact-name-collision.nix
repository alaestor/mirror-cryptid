{
  schemaVersion = 1;
  vault.provider = "luks";

  credentials."alice/key" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "x25519";
  };

  credentials."alice/key.public" = {
    type = "age";
    purpose = "encryption";
    policy.maxExposure = "offline";
    policy.rotationCadence = "1y";
    config.algorithm = "x25519";
  };
}
