# A mechanism no plugin publishes (ADR-0078) is unrepresentable rather than checked -- the
# same argument ADR-0048 makes for a group's `recipe`. `pgp` publishes `pgp-paperkey`; it
# publishes nothing named `paperkey`.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  outputs.paper-primary = {
    mechanism = "paperkey";
    class = "secret";
  };
}
