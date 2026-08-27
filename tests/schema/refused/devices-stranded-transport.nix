# Disabling every transport a token has strands the applet cryptid was told to
# provision -- never a sweep (ADR-0055).
{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.yubikey-primary.provision.openpgp = {
    transports = [
      "usb"
      "nfc"
    ];
    pins.user.prompt = true;
  };
}
