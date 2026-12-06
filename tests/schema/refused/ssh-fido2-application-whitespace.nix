{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.serial = "12345678";
  credentials."alice/ssh" = {
    type = "ssh";
    purpose = "authentication";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "1y";
    config.algorithm = "ed25519";
  };
  landings."alice/ssh".token = {
    recipe = "generate-on-card";
    config = {
      discoverable = true;
      application = "ssh:bad host";
      verifyRequired = true;
      touchRequired = true;
    };
  };
}
