{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.serial = "12345678";
  credentials."a" = {
    type = "linking";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "1y";
    config.next = "b.private";
  };
  credentials."b" = {
    type = "linking";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "1y";
    config.next = "a.private";
  };
  landings."a".token.recipe = "generate-on-card";
  landings."b".token.recipe = "generate-on-card";
}
