# An identity's primary is the key that certifies for it.
{
  schemaVersion = 1;
  vault.provider = "luks";
  identity.alice = {
    userids = [ "Alice Adams <alice@example.org>" ];
    primary = "alice/sign";
  };
  credentials."alice/sign" = {
    type = "pgp";
    purpose = "signing";
    exposure = "offline";
    algorithm = "ed25519";
    rotationCadence = "13mo";
  };
}
