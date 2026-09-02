# ADR-0075 (corrected in place): the co-residency refusal for `generate-on-card` subkeys
# naming an offline `certifiedBy` primary is scoped to `purpose == "signing"` only. This
# subkey is `encryption`, so it needs no embedded backsig and binds cleanly even though its
# `certifiedBy` primary, "alice/primary", is offline and never inside this token.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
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
  credentials."alice/card-encrypt" = {
    type = "pgp";
    purpose = "encryption";
    exposure = "hardware";
    rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      certifiedBy = "alice/primary";
    };
  };
  landings."alice/card-encrypt"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
