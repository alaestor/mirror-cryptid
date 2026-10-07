{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.serial = "12345678";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
    config.userids = [ "Alice <alice@example.org>" ];
  };
  landings."alice/primary".token = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
  outputs.paper = {
    mechanism = "pgp-paperkey";
    class = "secret";
    config.material = "alice/primary.private";
  };
}
