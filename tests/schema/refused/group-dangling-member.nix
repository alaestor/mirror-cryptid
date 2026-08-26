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
  groups.signers = {
    members = [
      "alice/primary"
      "alice/card-sign"
    ];
    output = "signers.asc";
    class = "public";
  };
}
