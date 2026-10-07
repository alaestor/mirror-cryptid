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
  outputs.sealed = {
    mechanism = "age-encrypt";
    class = "secret";
    config = {
      material = "alice/key.private";
      recipients = "alice/key.private";
    };
  };
}
