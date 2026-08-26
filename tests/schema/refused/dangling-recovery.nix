# `recovery` names another declared credential. Nothing is conjured into existence.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "offline";
    rotationCadence = "13mo";
    recovery = "alice/primary-bg";
    config.algorithm = "ed25519";
  };
}
