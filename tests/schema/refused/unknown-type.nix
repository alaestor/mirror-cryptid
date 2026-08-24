# `type`'s enum is the composed plugin set, so an undeclared plugin is unrepresentable.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."alice/primary" = {
    type = "gpg";
    purpose = "certification";
    exposure = "offline";
    algorithm = "ed25519";
    rotationCadence = "extend/13mo";
  };
}
