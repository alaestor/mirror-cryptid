# A certification is made with the certification key flag, which only a `certification`
# primary carries. Naming a signing subkey as the certifier declares a statement no key in
# the schema can make, so it is refused at evaluation rather than discovered when `sq`
# declines at `apply`.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  credentials."alice/sign" = {
    type = "pgp";
    purpose = "signing";
    policy.maxExposure = "offline";
    policy.rotationCadence = "3mo";
    config = {
      algorithm = "ed25519";
      certifiedBy = "alice/primary.private";
    };
  };
  credentials."alice/agent-primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams (agents) <alice+agents@example.org>" ];
    };
  };
  outputs."agent-certified" = {
    mechanism = "pgp-certify";
    class = "public";
    config = {
      material = "alice/agent-primary.public";
      certifier = "alice/sign.private";
    };
  };
}
