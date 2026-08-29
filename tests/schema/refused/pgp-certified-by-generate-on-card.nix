# ADR-0075: `certifiedBy` is a co-residency claim -- a primary's secret and a subkey's own
# secret must have met in one place (the vault, or a card) for the binding to be true. This
# subkey lands via `generate-on-card` (co-resident on the card), but names an *offline*
# `certifiedBy` primary that has never been inside that token -- an offline primary reaching
# across, refused at evaluation, beside ADR-0070's SIG-collision refusal.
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
