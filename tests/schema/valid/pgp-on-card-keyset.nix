# `oct admin generate` mints a whole keyset in one invocation -- the SIG slot as
# a hardware-exposure certification primary, DEC/AUT as its subkeys -- so the primary's own
# landing is the only one that calls `generate`, and the subkeys name it through
# `certifiedBy`. That is meaningful here because both land via
# `generate-on-card` on the *same* device -- co-resident, not an offline primary reaching
# across.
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
  landings."alice/primary"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
  landings."alice/card-encrypt"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.touchPolicy = "Cached";
  };
}
