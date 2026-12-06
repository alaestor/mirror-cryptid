# `oct admin generate` sets no expiry, so generate-on-card primaries cannot declare one.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary = {
    serial = "12345678";
  };
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      canSign = true;
      expiry = "1y";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  landings."alice/primary"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
