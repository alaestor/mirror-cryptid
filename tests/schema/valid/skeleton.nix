# The declaration this segment's walking skeleton mints: one offline PGP primary.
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
    meta.description = "Offline certification primary. Never leaves the vault.";
    config = {
      algorithm = "ed25519";
      expiry = "13mo";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
}
