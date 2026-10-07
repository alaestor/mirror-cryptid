{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token = { };
  credentials."alice/key" = {
    type = "signing-only";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "1y";
    config.algorithm = "ed25519";
  };
  credentials."alice/key/token" = {
    type = "signing-only";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "1y";
    config.algorithm = "ed25519";
  };
  landings."alice/key".token = {
    recipe = "copy-to-card";
    config.slot = "SIG";
  };
}
