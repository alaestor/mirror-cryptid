# PIV imports a vault-minted signing key. The private artifact remains in the vault.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.serial = "12345678";
  credentials."alice/piv-sign" = {
    type = "ssh";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config.algorithm = "ecdsa-p256";
  };
  landings."alice/piv-sign".token = {
    recipe = "copy-to-piv";
    config.slot = "9a";
    config.pinPolicy = "once";
    config.touchPolicy = "always";
  };
}
