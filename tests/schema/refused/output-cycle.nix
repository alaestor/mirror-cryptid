{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    algorithm = "ed25519";
    rotationCadence = "extend/13mo";
  };
  outputs = {
    paper-primary = {
      mechanism = "paperkey";
      inputs = [ "qr-paper-primary" ];
      class = "secret";
    };
    qr-paper-primary = {
      mechanism = "qrencode";
      inputs = [ "paper-primary" ];
      class = "secret";
    };
  };
}
