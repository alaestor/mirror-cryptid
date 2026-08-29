# ADR-0070: the OpenPGP applet's SIG slot holds one key. A hardware-exposure
# certification primary and a signing-purpose subkey cannot both land on the same
# device -- `oct admin generate` mints SIG unconditionally, so either one would remint the
# other as a side effect. Unrepresentable, refused at evaluation rather than offered as a
# `destructive` step.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    exposure = "hardware";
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
    config.algorithm = "ed25519";
  };
  landings."alice/primary"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
