{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.provision.openpgp = {
    transports = [ "nfc" ];
    pins.user.prompt = true;
    pins.admin.prompt = true;
  };
}
