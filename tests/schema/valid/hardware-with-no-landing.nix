# A hardware credential names no device of its own -- its residence is a `landing`,
# declared separately (ADR-0064). Zero landings is not an error; it is the ordinary
# unminted state, since `apply` on the credential alone has nothing to do.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "hardware";
    rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
}
