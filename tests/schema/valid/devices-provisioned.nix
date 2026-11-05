# A provisioned applet with an explicit serial and both PIN-producer spellings.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary = {
    meta.description = "Daily-driver token.";
    serial = "12345678";
    provision.openpgp = {
      retries = {
        user = 10;
        reset = 10;
        admin = 10;
      };
      pins.user = {
        prompt = true;
      };
      pins.admin = {
        command = [
          "diceware"
          "-n"
          "5"
        ];
      };
    };
    provision.piv = {
      retries = {
        pin = 10;
        puk = 10;
      };
      pins.pin.prompt = true;
      pins.puk.prompt = true;
      pins.management-key.prompt = true;
    };
  };
}
