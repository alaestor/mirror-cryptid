# A third-party certification binds a user ID on a primary. A subkey carries no user IDs
# of its own -- it wears the identities its `certifiedBy` primary already carries -- so
# certifying one names a binding that does not exist.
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
  credentials."alice/agent-sign" = {
    type = "pgp";
    purpose = "signing";
    policy.maxExposure = "offline";
    policy.rotationCadence = "3mo";
    config = {
      algorithm = "ed25519";
      certifiedBy = "alice/agent-primary.private";
    };
  };
  outputs."agent-certified" = {
    mechanism = "pgp-certify";
    class = "public";
    config = {
      material = "alice/agent-sign.public";
      certifier = "alice/primary.private";
    };
  };
}
