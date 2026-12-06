# A certification primary may itself be `hardware`-exposure, the same policy
# choice `exposure` already lets any other credential make. `oct admin generate` mints it
# straight onto the applet; nothing here mints anything offline.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary = {
    # The hardware double's own, so this fixture is applicable and not merely
    # evaluable: a landing is scoped to one physical token, which needs a serial.
    serial = "12345678";
    provision.openpgp = {
      # Producers rather than prompts: the applet has to exist before anything can be
      # landed on it, and a fixture that stops to ask cannot be swept.
      pins.user = {
        command = [
          "shuf"
          "-i"
          "100000-999999"
          "-n"
          "1"
        ];
      };
      pins.admin = {
        command = [
          "openssl"
          "rand"
          "-hex"
          "16"
        ];
      };
    };
    meta.description = "Daily-driver token.";
  };
  credentials."alice/primary" = {
    type = "pgp";
    purpose = "certification";
    policy.maxExposure = "hardware";
    policy.rotationCadence = "13mo";
    config = {
      algorithm = "ed25519";
      canSign = true;
      userids = [ "Alice Adams <alice@example.org>" ];
    };
  };
  landings."alice/primary"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
