# Every certificate already self-signs its own user IDs, so a primary certifying itself
# mints an artifact that adds no statement. The delegation this mechanism exists to record
# is between two distinct identities.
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
  outputs."self-certified" = {
    mechanism = "pgp-certify";
    class = "public";
    config = {
      material = "alice/primary.public";
      certifier = "alice/primary.private";
    };
  };
}
