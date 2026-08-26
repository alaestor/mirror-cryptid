# Every block the language has, including an output taking another output as its input.
{
  schemaVersion = 1;

  vault.provider = "age-tarball";

  devices.yubikey-primary.meta.description = "Daily-driver token.";

  identities.alice.meta.description = "Personal identity.";

  credentials = {
    "alice/primary" = {
      type = "pgp";
      identity = "alice";
      purpose = "certification";
      exposure = "offline";
      rotationCadence = "13mo";
      config = {
        algorithm = "ed25519";
        userids = [ "Alice Adams <alice@example.org>" ];
      };
    };

    "alice/card-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      exposure = "hardware";
      device = "yubikey-primary";
      rotationCadence = "13mo";
      recovery = "alice/primary";
      config.algorithm = "ed25519";
    };

    "alice/laptop-age" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      exposure = "offline";
      rotationCadence = "1y";
      config.algorithm = "x25519";
    };

    "alice/laptop-ssh" = {
      type = "ssh";
      identity = "alice";
      purpose = "authentication";
      exposure = "offline";
      rotationCadence = "1y";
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
