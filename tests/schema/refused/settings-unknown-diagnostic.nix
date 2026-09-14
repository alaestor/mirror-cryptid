# The diagnostic name set is core's own and closed, not free-form -- an
# operator who mistypes one gets a refusal naming the known set, not silence.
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
  settings.diagnostics.sole-certifer = "warn";
}
