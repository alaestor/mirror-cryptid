# ADR-0075: `certifiedBy` asserts that a specific primary's secret signed this key's
# binding -- true only where both secrets meet in one process, the vault. A
# `generate-on-card` landing's whole point is that this subkey's secret never leaves the
# token, so naming a `certifiedBy` primary alongside one is a contradiction knowable from
# the declaration alone. Refused at evaluation, beside ADR-0070's SIG-collision refusal.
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
