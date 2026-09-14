# The *binding* is legitimate here: an encryption subkey needs no embedded
# backsig, so it may name an offline `certifiedBy` primary. What it cannot do is exist. Only
# a primary's own `generate-on-card` landing mints a keyset, and no primary is
# landed on this token at all, so the DEC slot has nobody to fill it.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "offline";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  credentials."alice/card-encrypt" = {
    type = "pgp";
    purpose = "encryption";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      certifiedBy = "alice/primary.private";
    };
  };
  landings."alice/card-encrypt"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
