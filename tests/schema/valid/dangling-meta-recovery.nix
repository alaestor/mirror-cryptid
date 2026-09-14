# `meta.recovery` is exposition only -- checked by nothing, unlike a `landing`'s `recipe`
# or a group's `recipe`. Naming a credential that does not exist is not a refusal.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    meta.recovery = "alice/primary-bg";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
}
