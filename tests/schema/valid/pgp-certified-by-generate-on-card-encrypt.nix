# ADR-0075 (corrected in place): the co-residency refusal for `generate-on-card` subkeys
# naming an offline `certifiedBy` primary is scoped to `purpose == "signing"` only. This
# subkey is `encryption`, so it needs no embedded backsig and binds cleanly even though its
# `certifiedBy` primary, "alice/primary", is offline and never inside this token.
#
# Evaluation-only. The schema is valid and the binding is the point, but nothing can apply
# it: only a primary's own `generate-on-card` landing mints a keyset (ADR-0076), and this
# primary is offline with no landing at all, so the DEC slot has no one to fill it.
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
