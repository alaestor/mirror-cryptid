{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  outputs.paper-primary = {
    mechanism = "paperkey";
    inputs = [ "alice/secondary" ];
    class = "secret";
  };
}
