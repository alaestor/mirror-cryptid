# A hardware credential names no device of its own -- its residence is a `landing`,
# declared separately. Zero landings is valid. Without a generating landing,
# `apply` mints the credential in the vault even under a hardware exposure ceiling.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
}
