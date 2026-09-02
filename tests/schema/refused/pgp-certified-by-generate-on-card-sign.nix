# ADR-0075 (corrected in place): the co-residency refusal is scoped to `purpose ==
# "signing"` only -- an operator who wants a resident signing subkey certified by an
# offline primary is still asking for what `sq` cannot build. This subkey lands via
# `generate-on-card` (co-resident on the card), but names an *offline* `certifiedBy`
# primary that has never been inside that token -- refused at evaluation, beside
# ADR-0070's SIG-collision refusal.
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
  credentials."alice/card-sign" = {
    type = "pgp";
    purpose = "signing";
    exposure = "hardware";
    rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      certifiedBy = "alice/primary";
    };
  };
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
