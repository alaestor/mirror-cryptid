# Re-sealing a secret-class output derived from an offline credential to a host-resident recipient must fail.
{
  schemaVersion = 1;
  vault.provider = "age-tarball";
  identities.alice = { };
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy = {
      maxExposure = "offline";
      rotationCadence = "5y";
    };
    config = {
      algorithm = "ed25519";
      userids = [ "Alice <alice@example.org>" ];
    };
  };
  credentials."alice/offline-age" = {
    type = "age";
    purpose = "encryption";
    policy = {
      maxExposure = "offline";
      rotationCadence = "1y";
    };
    config.algorithm = "x25519";
  };
  credentials."alice/host-age" = {
    type = "age";
    purpose = "encryption";
    policy = {
      maxExposure = "host-resident";
      rotationCadence = "1y";
    };
    config.algorithm = "x25519";
  };
  groups.re-seal-recipients = {
    class = "public";
    output = "recipients.txt";
    members = [
      { name = "alice/offline-age.public"; }
      { name = "alice/host-age.public"; }
    ];
  };
  outputs.revocation = {
    mechanism = "pgp-revoke";
    class = "secret";
    config.material = "alice/primary.private";
  };
  outputs.re-sealed = {
    mechanism = "age-encrypt";
    class = "public";
    config = {
      material = "revocation";
      recipients = "re-seal-recipients";
    };
  };
}
