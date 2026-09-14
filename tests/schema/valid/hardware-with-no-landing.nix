# A hardware credential names no device of its own -- its residence is a `landing`,
# declared separately. Zero landings is not an error; it is the ordinary
# unminted state, since `apply` on the credential alone has nothing to do.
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
