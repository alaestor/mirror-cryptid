# A real plugin's landing `config`, not the synthetic `signing-only` fixture's: `ssh`
# publishes `generate-on-card` for FIDO2 and `copy-to-piv` for PIV, and a `landing` module with
# `discoverable`, `application` (must begin `ssh:`), `verifyRequired`, and `touchRequired`,
# in `ssh-keygen -sk`'s own vocabulary.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.serial = "12345678";
  devices.yubikey-primary.meta.description = "Daily-driver token.";
  credentials."alice/card-login" = {
    type = "ssh";
    purpose = "authentication";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config.algorithm = "ed25519";
  };
  landings."alice/card-login"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.discoverable = true;
    config.application = "ssh:alice";
    config.verifyRequired = true;
    config.touchRequired = true;
  };
}
