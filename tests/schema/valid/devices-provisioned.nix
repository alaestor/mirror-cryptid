# The device declaration language in full: serial, a provisioned applet with policy
# fields cryptid invents no vocabulary for, a disabled transport that does not strand
# the applet, and both PIN-producer spellings (ADR-0054/0055/0059).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary = {
    meta.description = "Daily-driver token.";
    serial = "12345678";
    provision.openpgp = {
      touchPolicy = "cached";
      retries = {
        user = 5;
        admin = 3;
        reset = 3;
      };
      transports = [ "nfc" ];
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
