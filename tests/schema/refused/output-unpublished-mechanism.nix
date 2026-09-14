# A mechanism no plugin publishes is unrepresentable rather than checked, like an
# unpublished group `recipe`. `pgp` publishes `pgp-paperkey`; it
# publishes nothing named `paperkey`.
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
  outputs.paper-primary = {
    mechanism = "paperkey";
    class = "secret";
  };
}
