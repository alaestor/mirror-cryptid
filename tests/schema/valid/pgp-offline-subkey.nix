# ADR-0070's second half: an `offline` sign/encrypt/authenticate subkey, minted into the
# vault under a named certification primary (`config.certifiedBy`) -- what finally gives
# `copy-to-card` material to stage. `userids` is the primary's alone; a subkey wears the
# identities its primary already carries.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  credentials."alice/primary-encrypt" = {
    type = "pgp";
    purpose = "encryption";
    exposure = "offline";
    rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      certifiedBy = "alice/primary";
    };
  };
}
