# A provisioned applet with an explicit serial and both PIN-producer spellings.
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary = {
    meta.description = "Daily-driver token.";
    serial = "12345678";
    provision.openpgp = {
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
  };
}
