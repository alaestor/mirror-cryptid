# A generate-on-card certification primary always receives both Certify and Sign
# capabilities from the OpenPGP card, so the schema requires explicit `canSign = true`.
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
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  landings."alice/primary"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
