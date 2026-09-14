# Evaluation-only: `signing-only` is a test plugin (tests/schema/test-plugins.nix), so the
# corpus can exercise landing refusals without a first-party hardware plugin. Nothing can
# apply it.
#
# One credential landed on two tokens: the case a single `device` field could never say
# directly. Only the first selects `generate-on-card`; the second copies it, which is
# the only way a second token can carry the same name.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  devices.yubikey-backup.meta.description = "Backup token.";
  credentials."alice/card-sign" = {
    type = "signing-only";
    purpose = "signing";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-sign"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.slot = "SIG";
  };
  landings."alice/card-sign"."yubikey-backup" = {
    recipe = "copy-to-card";
    config.slot = "SIG";
  };
}
