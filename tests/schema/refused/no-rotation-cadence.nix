# Every credential has a rotation policy, even one with a native expiry.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    config = {
      algorithm = "ed25519";
      expiry = "13mo";
    };
  };
}
