# Every block the language has, including an output taking another output as its input.
{
  schemaVersion = 1;

  vault.provider = "age-tarball";

  devices.yubikey-primary.meta.description = "Daily-driver token.";

  identity.alice = {
    userids = [ "Alice Adams <alice@example.org>" ];
    primary = "alice/primary";
  };

  credentials = {
    "alice/primary" = {
      type = "pgp";
      purpose = "certification";
      exposure = "offline";
      rotationCadence = "13mo";
      config.algorithm = "ed25519";
    };

    "alice/card-sign" = {
      type = "pgp";
      purpose = "signing";
      exposure = "hardware";
      device = "yubikey-primary";
      rotationCadence = "13mo";
      recovery = "alice/primary";
      config.algorithm = "ed25519";
    };
  };

  groups.signers = {
    members = [
      "alice/primary"
      "alice/card-sign"
    ];
    output = "signers.asc";
    class = "public";
    policy.max-exposure = "hardware";
    policy.mutually-encryptable = true;
  };

  outputs = {
    paper-primary = {
      mechanism = "paperkey";
      inputs = [ "alice/primary" ];
      class = "secret";
    };

    qr-paper-primary = {
      mechanism = "qrencode";
      inputs = [ "paper-primary" ];
      class = "secret";
    };
  };
}
