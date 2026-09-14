# The settings block, a known diagnostic levelled by the operator,
# and `warnings-as-errors` -- all optional, none required for a schema to evaluate.
{
  schemaVersion = 1;
  vault.provider = "luks";
  identities.alice.meta.description = "Personal identity.";
  credentials."alice/primary" = {
    type = "pgp";
    identity = "alice";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      expiry = "13mo";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  settings = {
    warnings-as-errors = true;
    diagnostics."pgp-algorithm-agrees" = "off";
  };
}
