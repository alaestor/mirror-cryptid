{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  outputs = {
    paper-primary = {
      mechanism = "pgp-paperkey";
      config.material = "qr-paper-primary";
      class = "secret";
    };
    qr-paper-primary = {
      mechanism = "qrencode";
      config.material = "paper-primary";
      class = "secret";
    };
  };
}
