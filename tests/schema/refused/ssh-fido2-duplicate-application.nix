{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.serial = "12345678";
  credentials."alice/ssh-one" = {
    type = "ssh";
    purpose = "authentication";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "1y";
    config.algorithm = "ed25519";
  };
  credentials."alice/ssh-two" = {
    type = "ssh";
    purpose = "authentication";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "1y";
    config.algorithm = "ed25519";
  };
  landings."alice/ssh-one".token = {
    recipe = "generate-on-card";
    config = {
      discoverable = true;
      application = "ssh:shared";
      verifyRequired = true;
      touchRequired = true;
    };
  };
  landings."alice/ssh-two".token = {
    recipe = "generate-on-card";
    config = {
      discoverable = true;
      application = "ssh:shared";
      verifyRequired = true;
      touchRequired = true;
    };
  };
}
