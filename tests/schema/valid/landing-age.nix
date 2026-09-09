# A real plugin's landing `config`, not the synthetic `signing-only` fixture's: `age`
# publishes only `generate-on-card` (PIV cannot import) and a `landing` module with `slot`
# (one of PIV's twenty retired slots, 82-95), `pinPolicy`, and `touchPolicy`, in
# `age-plugin-yubikey`'s own vocabulary.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary = {
    # The hardware double's own, so this fixture is applicable and not merely
    # evaluable: a landing is scoped to one physical token, which needs a serial.
    serial = "12345678";
    provision.piv = {
      # Producers rather than prompts: the applet has to exist before anything can be
      # landed on it, and a fixture that stops to ask cannot be swept.
      pins.pin = {
        # A prompt, unlike its neighbours: `age-plugin-yubikey` asks for the PIV PIN
        # through its own terminal UI rather than taking the one cryptid holds, so a
        # generated value would authenticate provisioning and then fail every later use.
        prompt = true;
      };
      pins.puk = {
        command = [
          "shuf"
          "-i"
          "10000000-99999999"
          "-n"
          "1"
        ];
      };
      pins.management-key = {
        command = [
          "openssl"
          "rand"
          "-hex"
          "24"
        ];
      };
    };
    meta.description = "Daily-driver token.";
  };
  credentials."alice/card-encrypt" = {
    type = "age";
    purpose = "encryption";
    exposure = "hardware";
    rotationCadence = "13mo";
    config.algorithm = "x25519";
  };
  landings."alice/card-encrypt"."yubikey-primary" = {
    recipe = "generate-on-card";
    config.slot = "82";
    config.pinPolicy = "once";
    # `always`, not `cached`: the hardware double's PIV applet reports firmware 4.0.0
    # (`hardware-double/responder/piv.py`) and `cached` needs 4.3, so `cached` has no
    # simulated coverage until the double claims a later version.
    config.touchPolicy = "always";
  };
}
