# The `signing-only` test plugin implements one capability; this names another.
{
  schemaVersion = 1;
  vault.provider = "luks";
  credentials."ci/token" = {
    type = "signing-only";
    purpose = "encryption";
    exposure = "offline";
    algorithm = "test";
    rotationCadence = "1y";
  };
}
