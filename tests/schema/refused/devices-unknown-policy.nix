{
  schemaVersion = 1;
  vault.provider = "luks";
  devices.token.provision.openpgp = {
    touchPolicy = "always";
    pins.user.prompt = true;
    pins.admin.prompt = true;
  };
}
