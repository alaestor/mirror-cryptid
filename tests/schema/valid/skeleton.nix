# The declaration this segment's walking skeleton mints: one offline PGP primary.
{
  schemaVersion = 1;

  vault.provider = "luks";

  identity.alice = {
    userids = [ "Alice Adams <alice@example.org>" ];
    primary = "alice/primary";
  };

  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    algorithm = "ed25519";
    expiry = "13mo";
    rotationCadence = "extend/13mo";
    meta.description = "Offline certification primary. Never leaves the vault.";
  };
}
