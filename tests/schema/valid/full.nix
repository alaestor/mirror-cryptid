# Every block the language has, including an output taking another output as its input.
#
# Evaluation-only: it names the `qrencode` mechanism, which the schema publishes and no
# plugin implements yet (plan/12-sealing-host-material), so `plan` refuses before anything
# can be applied.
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
      policy.maxExposure = "offline";
      policy.rotationCadence = "13mo";
      config = {
        algorithm = "ed25519";
        userids = [ "Alice Adams <alice@example.org>" ];
      };
    };

    "alice/card-sign" = {
      type = "pgp";
      identity = "alice";
      purpose = "signing";
      policy.maxExposure = "hardware";
      policy.rotationCadence = "13mo";
      meta.recovery = "alice/primary";
      config = {
        algorithm = "ed25519";
        certifiedBy = "alice/primary.private";
      };
    };

    "alice/laptop-age" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "x25519";
    };

    "alice/desktop-age" = {
      type = "age";
      identity = "alice";
      purpose = "encryption";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "x25519";
    };

    "alice/laptop-ssh" = {
      type = "ssh";
      identity = "alice";
      purpose = "authentication";
      policy.maxExposure = "offline";
      policy.rotationCadence = "1y";
      config.algorithm = "ed25519";
    };
  };

  groups.signers = {
    members = [
      "alice/primary.public"
      "alice/card-sign.public"
    ];
    output = "signers.asc";
    class = "public";
    policy.max-exposure = "hardware";
    recipe = "mutually-encryptable";
  };

  groups.recipients = {
    # A qualified ingredient entry alongside a bare-name one, so the corpus
    # exercises both shapes at once: the bare name still evaluates unchanged.
    members = [
      { name = "alice/laptop-age.public"; }
      "alice/desktop-age.public"
    ];
    output = "recipients.txt";
    class = "public";
    recipe = "mutually-encryptable";
  };

  outputs = {
    paper-primary = {
      mechanism = "pgp-paperkey";
      config.material = "alice/primary.private";
      class = "secret";
    };

    qr-paper-primary = {
      mechanism = "qrencode";
      config.material = "paper-primary";
      class = "secret";
    };
  };
}
